// SPDX-License-Identifier: Apache-2.0 OR MIT

package suites

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha3"
)

// wrapping is the HPKE half of a suite: single-shot, base mode, AES-256-GCM.
type wrapping struct {
	kem hpke.KEM
	kdf hpke.KDF
	enc int
}

func (w wrapping) publicKey(seed []byte) ([]byte, error) {
	k, err := w.kem.NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// checkPublicKey leaves the length, the ML-KEM coefficients and the P-384 point
// to the library, which rejects all three.
func (w wrapping) checkPublicKey(public []byte) error {
	_, err := w.kem.NewPublicKey(public)
	return err
}

func (w wrapping) Wrap(public, info, fileKey []byte) (enc, wrapped []byte, err error) {
	pk, err := w.kem.NewPublicKey(public)
	if err != nil {
		return nil, nil, err
	}
	out, err := hpke.Seal(pk, w.kdf, hpke.AES256GCM(), info, fileKey)
	if err != nil {
		return nil, nil, err
	}
	return out[:w.enc:w.enc], out[w.enc:], nil
}

func (w wrapping) Unwrap(seed, info, enc, wrapped []byte) ([]byte, error) {
	k, err := w.kem.NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	if len(enc) != w.enc {
		return nil, errInvalid
	}
	sealed := make([]byte, 0, len(enc)+len(wrapped))
	sealed = append(append(sealed, enc...), wrapped...)
	fileKey, err := hpke.Open(k, w.kdf, hpke.AES256GCM(), info, sealed)
	if err != nil {
		return nil, err
	}
	if len(fileKey) != FileKeySize {
		return nil, errInvalid
	}
	return fileKey, nil
}

// checkX25519 rejects a public key that is not the shortest form of its value.
// The library would reduce it silently, and one key would then have two
// identifiers. The number is little-endian and must be below 2^255 - 19.
func checkX25519(public []byte) error {
	if public[31] < 0x7f {
		return nil
	}
	if public[31] > 0x7f {
		return errInvalid
	}
	for _, b := range public[1:31] {
		if b != 0xff {
			return nil
		}
	}
	if public[0] >= 0xed {
		return errInvalid
	}
	return nil
}

// checkP384Seed rejects the seeds that give no valid P-384 number. The library
// would go on to the next bytes of the stream, and the specification says that
// such a seed is invalid.
func checkP384Seed(seed []byte) error {
	expanded := sha3.SumSHAKE256(seed, mlkem.SeedSize+48)
	_, err := ecdh.P384().NewPrivateKey(expanded[mlkem.SeedSize:])
	return err
}
