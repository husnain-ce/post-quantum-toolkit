// SPDX-License-Identifier: Apache-2.0 OR MIT

// Command go answers the questions of check.py with Go's standard library, the
// same calls that the suites package of the library makes.
package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"os"
)

type question struct {
	Op                                             string
	Set                                            string
	Seed, Key, Public, Message, Context, Signature hexBytes
	Ciphertext, Info, Salt, Nonce, Associated, Enc hexBytes
	Size                                           int
}

type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	*h = b
	return err
}

var errRefused = errors.New("refused")

func main() {
	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	decode := json.NewDecoder(in)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for decode.More() {
		var q question
		if err := decode.Decode(&q); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if result, err := answer(q); err != nil {
			fmt.Fprintln(out, "refused")
		} else {
			fmt.Fprintf(out, "ok %x\n", result)
		}
	}
}

func answer(q question) ([]byte, error) {
	switch q.Op {
	case "mlkem-public":
		if q.Set == "768" {
			k, err := mlkem.NewDecapsulationKey768(q.Seed)
			if err != nil {
				return nil, err
			}
			return k.EncapsulationKey().Bytes(), nil
		}
		k, err := mlkem.NewDecapsulationKey1024(q.Seed)
		if err != nil {
			return nil, err
		}
		return k.EncapsulationKey().Bytes(), nil
	case "mlkem-check":
		if q.Set == "768" {
			_, err := mlkem.NewEncapsulationKey768(q.Public)
			return nil, err
		}
		_, err := mlkem.NewEncapsulationKey1024(q.Public)
		return nil, err
	case "mlkem-open":
		if q.Set == "768" {
			k, err := mlkem.NewDecapsulationKey768(q.Seed)
			if err != nil {
				return nil, err
			}
			return k.Decapsulate(q.Ciphertext)
		}
		k, err := mlkem.NewDecapsulationKey1024(q.Seed)
		if err != nil {
			return nil, err
		}
		return k.Decapsulate(q.Ciphertext)
	case "hpke-open":
		k, err := hpke.MLKEM1024().NewPrivateKey(q.Seed)
		if err != nil {
			return nil, err
		}
		r, err := hpke.NewRecipient(q.Enc, k, hpke.HKDFSHA384(), hpke.AES256GCM(), q.Info)
		if err != nil {
			return nil, err
		}
		return r.Open(q.Associated, q.Ciphertext)
	case "mldsa-public":
		k, err := mldsa.NewPrivateKey(parameters(q.Set), q.Seed)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes(), nil
	case "mldsa-verify":
		k, err := mldsa.NewPublicKey(parameters(q.Set), q.Public)
		if err != nil {
			return nil, err
		}
		return nil, mldsa.Verify(k, q.Message, q.Signature, &mldsa.Options{Context: string(q.Context)})
	case "ed25519-verify":
		if len(q.Public) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(q.Public), q.Message, q.Signature) {
			return nil, errRefused
		}
		return nil, nil
	case "p384-verify":
		return nil, verifyP384(q)
	case "p384-agree":
		return agree(ecdh.P384(), q)
	case "x25519-agree":
		return agree(ecdh.X25519(), q)
	case "hkdf":
		h := map[string]func() hash.Hash{"256": sha256.New, "384": sha512.New384}[q.Set]
		return hkdf.Key(h, q.Key, q.Salt, string(q.Info), q.Size)
	case "gcm-open":
		block, err := aes.NewCipher(q.Key)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		return gcm.Open(nil, q.Nonce, q.Ciphertext, q.Associated)
	}
	fmt.Fprintln(os.Stderr, "unknown question", q.Op)
	os.Exit(2)
	return nil, nil
}

func parameters(set string) mldsa.Parameters {
	if set == "65" {
		return mldsa.MLDSA65()
	}
	return mldsa.MLDSA87()
}

func agree(curve ecdh.Curve, q question) ([]byte, error) {
	private, err := curve.NewPrivateKey(q.Key)
	if err != nil {
		return nil, err
	}
	public, err := curve.NewPublicKey(q.Public)
	if err != nil {
		return nil, err
	}
	return private.ECDH(public)
}

func verifyP384(q question) error {
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), q.Public)
	if err != nil || len(q.Signature) != 96 {
		return errRefused
	}
	digest := sha512.Sum384(q.Message)
	r, s := new(big.Int).SetBytes(q.Signature[:48]), new(big.Int).SetBytes(q.Signature[48:])
	if !ecdsa.Verify(k, digest[:], r, s) {
		return errRefused
	}
	return nil
}
