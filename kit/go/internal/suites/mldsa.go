// SPDX-License-Identifier: Apache-2.0 OR MIT

package suites

import (
	"crypto/mldsa"
	"errors"
	"sync"
)

func mldsaPublicKey(p mldsa.Parameters, seed []byte) ([]byte, error) {
	k, err := mldsa.NewPrivateKey(p, seed)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

func mldsaSign(p mldsa.Parameters, seed, message []byte, context string) ([]byte, error) {
	if err := selfTest(); err != nil {
		return nil, err
	}
	k, err := mldsa.NewPrivateKey(p, seed)
	if err != nil {
		return nil, err
	}
	return k.Sign(nil, message, &mldsa.Options{Context: context})
}

func mldsaVerify(p mldsa.Parameters, public, message, signature []byte, context string) error {
	if err := selfTest(); err != nil {
		return err
	}
	k, err := mldsa.NewPublicKey(p, public)
	if err != nil {
		return err
	}
	return mldsa.Verify(k, message, signature, &mldsa.Options{Context: context})
}

// selfTest runs once. A library that ignored the context string would accept a
// signature made for another purpose, and nothing else here would notice.
var selfTest = sync.OnceValue(func() error {
	return checkContext(mldsa.Verify)
})

type verifyFunc func(*mldsa.PublicKey, []byte, []byte, *mldsa.Options) error

func checkContext(verify verifyFunc) error {
	unusable := errors.New("the ML-DSA of this runtime does not handle contexts")
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}
	message := []byte("self-test")
	signature, err := k.Sign(nil, message, &mldsa.Options{Context: "one"})
	if err != nil {
		return err
	}
	if verify(k.PublicKey(), message, signature, &mldsa.Options{Context: "one"}) != nil {
		return unusable
	}
	if verify(k.PublicKey(), message, signature, &mldsa.Options{Context: "two"}) == nil {
		return unusable
	}
	return nil
}
