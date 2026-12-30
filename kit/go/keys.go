// SPDX-License-Identifier: Apache-2.0 OR MIT

package hfc

import (
	"encoding/hex"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/keys"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

// ID identifies a recipient, signer or policy. It is public and stable
// across files. Compare IDs over a trusted channel when exchanging keys.
type ID [32]byte

// String returns the ID as 64 hex digits.
func (id ID) String() string { return hex.EncodeToString(id[:]) }

// The names of the three suites.
const (
	HybridX25519 = "hybrid-x25519"
	HybridP384   = "hybrid-p384"
	Pure1024     = "pure-1024"
)

func findSuite(name string) (suites.Suite, error) {
	s, ok := suites.ByName(name)
	if !ok {
		return nil, badArgument("There is no such suite. Use hybrid-x25519, hybrid-p384 or pure-1024.")
	}
	return s, nil
}

// EncryptionKey is the public key of a recipient.
type EncryptionKey struct{ key *keys.Public }

// VerificationKey is the public key of a signer.
type VerificationKey struct{ key *keys.Public }

// DecryptionKey is the secret key of a recipient. Printing it shows only its
// kind and suite.
type DecryptionKey struct{ key *keys.Secret }

// SigningKey is the secret key of a signer. Printing it shows only its kind and
// suite.
type SigningKey struct{ key *keys.Secret }

// GenerateDecryptionKey makes a key for receiving files. Pass [HybridX25519],
// [HybridP384] or [Pure1024] for suite.
func GenerateDecryptionKey(suite string) (*DecryptionKey, error) {
	k, err := generate(suite, suites.Encryption)
	if err != nil {
		return nil, err
	}
	return &DecryptionKey{k}, nil
}

// GenerateSigningKey makes a signing key for [HybridX25519], [HybridP384]
// or [Pure1024].
func GenerateSigningKey(suite string) (*SigningKey, error) {
	k, err := generate(suite, suites.Signing)
	if err != nil {
		return nil, err
	}
	return &SigningKey{k}, nil
}

func generate(name string, use suites.Use) (*keys.Secret, error) {
	suite, err := findSuite(name)
	if err != nil {
		return nil, err
	}
	k, err := keys.Generate(suite, use)
	if err != nil {
		return nil, public(err)
	}
	return k, nil
}

// ParseEncryptionKey reads the text of a key file.
func ParseEncryptionKey(text string) (*EncryptionKey, error) {
	k, err := keys.ParsePublic(text, suites.Encryption)
	if err != nil {
		return nil, public(err)
	}
	return &EncryptionKey{k}, nil
}

// ParseVerificationKey reads one public verification key. Parsing alone
// establishes no trust. An Ed25519 part of the correct length is accepted
// as text even if it encodes no point. Verification then fails in [Open].
func ParseVerificationKey(text string) (*VerificationKey, error) {
	k, err := keys.ParsePublic(text, suites.Signing)
	if err != nil {
		return nil, public(err)
	}
	return &VerificationKey{k}, nil
}

// ParseDecryptionKey reads the text of a key file.
func ParseDecryptionKey(text string) (*DecryptionKey, error) {
	k, err := keys.ParseSecret(text, suites.Encryption)
	if err != nil {
		return nil, public(err)
	}
	return &DecryptionKey{k}, nil
}

// ParseSigningKey reads the text of a key file.
func ParseSigningKey(text string) (*SigningKey, error) {
	k, err := keys.ParseSecret(text, suites.Signing)
	if err != nil {
		return nil, public(err)
	}
	return &SigningKey{k}, nil
}

// ID returns the recipient ID.
func (k *EncryptionKey) ID() ID {
	if k == nil || k.key == nil {
		return ID{}
	}
	return k.key.ID
}

// Suite returns the name of the suite.
func (k *EncryptionKey) Suite() string {
	if k == nil || k.key == nil {
		return ""
	}
	return k.key.Suite.Name()
}

// String returns the text form, which ParseEncryptionKey reads.
func (k *EncryptionKey) String() string {
	if k == nil || k.key == nil {
		return "[empty key]"
	}
	return k.key.Text()
}

// ID returns the signer ID.
func (k *VerificationKey) ID() ID {
	if k == nil || k.key == nil {
		return ID{}
	}
	return k.key.ID
}

// Suite returns the name of the suite.
func (k *VerificationKey) Suite() string {
	if k == nil || k.key == nil {
		return ""
	}
	return k.key.Suite.Name()
}

// String returns the text form, which ParseVerificationKey reads.
func (k *VerificationKey) String() string {
	if k == nil || k.key == nil {
		return "[empty key]"
	}
	return k.key.Text()
}

// Public returns the key to give to people who write files for you.
func (k *DecryptionKey) Public() *EncryptionKey {
	if k == nil || k.key == nil {
		return nil
	}
	return &EncryptionKey{k.key.Public}
}

// SecretText returns the text form with the secret in it. Write it to a file
// that only you can read.
func (k *DecryptionKey) SecretText() string {
	if k == nil || k.key == nil {
		return ""
	}
	return k.key.Text()
}

// String shows the kind and the suite, and never the secret.
func (k *DecryptionKey) String() string {
	if k == nil || k.key == nil {
		return "[empty key]"
	}
	return k.key.Hidden()
}

// MarshalText returns the same as String, so that a log or a JSON document gets
// no secret by accident.
func (k *DecryptionKey) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// Public returns the key to give to people who read your files.
func (k *SigningKey) Public() *VerificationKey {
	if k == nil || k.key == nil {
		return nil
	}
	return &VerificationKey{k.key.Public}
}

// SecretText returns the text form with the secret in it. Write it to a file
// that only you can read.
func (k *SigningKey) SecretText() string {
	if k == nil || k.key == nil {
		return ""
	}
	return k.key.Text()
}

// String shows the kind and the suite, and never the secret.
func (k *SigningKey) String() string {
	if k == nil || k.key == nil {
		return "[empty key]"
	}
	return k.key.Hidden()
}

// MarshalText returns the same as String, so that a log or a JSON document gets
// no secret by accident.
func (k *SigningKey) MarshalText() ([]byte, error) { return []byte(k.String()), nil }
