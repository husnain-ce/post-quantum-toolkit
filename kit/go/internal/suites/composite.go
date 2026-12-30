// SPDX-License-Identifier: Apache-2.0 OR MIT

package suites

import (
	"crypto/mldsa"
	"crypto/sha512"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/rules"
)

const signatureContext = rules.Version + " file"

// classic is the older half of a composite signature.
type classic interface {
	publicKey(seed []byte) ([]byte, error)
	checkPublicKey(public []byte) error
	sign(seed, message []byte) ([]byte, error)
	verify(public, message, signature []byte) error
}

// composite is ML-DSA next to a classic signature, as in RFC 10073. The
// ML-DSA part comes first in keys and signatures.
type composite struct {
	params  mldsa.Parameters
	label   string
	classic classic
}

func (c composite) publicKey(seed []byte) ([]byte, error) {
	if len(seed) < mldsa.PrivateKeySize {
		return nil, errInvalid
	}
	first, err := mldsaPublicKey(c.params, seed[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	second, err := c.classic.publicKey(seed[mldsa.PrivateKeySize:])
	if err != nil {
		return nil, err
	}
	return append(first, second...), nil
}

func (c composite) checkPublicKey(public []byte) error {
	size := c.params.PublicKeySize()
	if len(public) < size {
		return errInvalid
	}
	return c.classic.checkPublicKey(public[size:])
}

func (c composite) message(body []byte) []byte {
	return representative(c.label, signatureContext, body)
}

// representative is M' of RFC 10073, section 2.2. Both halves sign it.
func representative(label, context string, body []byte) []byte {
	digest := sha512.Sum512(body)
	t := []byte("CompositeAlgorithmSignatures2025" + label)
	t = append(t, byte(len(context)))
	t = append(t, context...)
	return append(t, digest[:]...)
}

func (c composite) Sign(seed, body []byte) ([]byte, error) {
	if len(seed) < mldsa.PrivateKeySize {
		return nil, errInvalid
	}
	t := c.message(body)
	first, err := mldsaSign(c.params, seed[:mldsa.PrivateKeySize], t, c.label)
	if err != nil {
		return nil, err
	}
	second, err := c.classic.sign(seed[mldsa.PrivateKeySize:], t)
	if err != nil {
		return nil, err
	}
	return append(first, second...), nil
}

func (c composite) Verify(public, body, signature []byte) error {
	keySize, sigSize := c.params.PublicKeySize(), c.params.SignatureSize()
	if len(public) < keySize || len(signature) < sigSize {
		return errInvalid
	}
	t := c.message(body)
	first := mldsaVerify(c.params, public[:keySize], t, signature[:sigSize], c.label)
	second := c.classic.verify(public[keySize:], t, signature[sigSize:])
	if first != nil || second != nil {
		return errInvalid
	}
	return nil
}

// alone is ML-DSA without a second signature.
type alone struct {
	params mldsa.Parameters
}

func (a alone) publicKey(seed []byte) ([]byte, error) { return mldsaPublicKey(a.params, seed) }

func (a alone) checkPublicKey(public []byte) error {
	if len(public) != a.params.PublicKeySize() {
		return errInvalid
	}
	return nil
}

func (a alone) message(body []byte) []byte {
	digest := sha512.Sum512(body)
	return append([]byte(rules.Version+" pure-1024"), digest[:]...)
}

func (a alone) Sign(seed, body []byte) ([]byte, error) {
	return mldsaSign(a.params, seed, a.message(body), signatureContext)
}

func (a alone) Verify(public, body, signature []byte) error {
	return mldsaVerify(a.params, public, a.message(body), signature, signatureContext)
}
