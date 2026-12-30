// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

const version = "hybrid-file-crypto/v0"

// Open has already checked the layout. Each field consumes the next bytes
// once, so the offsets printed here are the ones used by the replay.
type trace struct {
	strings.Builder
	file []byte
	at   int
}

func (t *trace) field(name string, n int, use string) []byte {
	start := t.at
	t.at += n
	fmt.Fprintf(t, "| %s | %d | %d | %s |\n", name, start, n, use)
	return t.file[start:t.at]
}

func (t *trace) replay(secret, public string, h hfc.Header) ([]byte, error) {
	fmt.Fprintln(t, "| Field | Offset | Bytes | Source or use |")
	fmt.Fprintln(t, "| --- | ---: | ---: | --- |")
	t.field("Magic", 3, "HFC")
	t.field("Version", 1, "Format 0")
	suite := t.field("Suite", 2, h.Suite)
	t.field("Policy ID", 32, "Matches the test policy")
	t.field("Policy version", 8, fmt.Sprint(h.PolicyVersion))
	t.field("Time", 8, fmt.Sprintf("%d UTC seconds since 1970", h.Time.Unix()))
	t.field("Purpose length", 1, fmt.Sprint(len(h.Purpose)))
	t.field("Purpose", len(h.Purpose), h.Purpose)
	t.field("Signed", 1, "Signature required")
	t.field("Signer ID", 32, "Selects the trusted verification key")
	t.field("Recipient count", 2, fmt.Sprint(len(h.Recipients)))
	id := t.field("Recipient ID", 32, "Matches the decryption key's public half")
	start := t.at
	t.field("ML-KEM ciphertext", mlkem.CiphertextSize768, "First part of enc")
	t.field("X25519 public key", 32, "Rest of enc")
	t.field("Wrapped key", 48, "Encrypted file key and GCM tag")
	entry := t.file[start:t.at]
	header := t.file[:t.at]
	tag := t.field("Header tag M", sha256.Size, "HMAC over H")

	// The signature has fixed width, so the bytes before it determine
	// where the last record ends, even if that record is full.
	body := t.file[:len(t.file)-mldsa.MLDSA65SignatureSize-ed25519.SignatureSize]
	if err := verify(public, body, t.file[len(body):]); err != nil {
		return nil, err
	}
	info := append([]byte(version+" recipient"), suite...)
	info = append(info, id...)
	gcm, err := payloadCipher(secret, info, entry, header, tag)
	if err != nil {
		return nil, err
	}
	var plain []byte
	for i := 0; t.at < len(body); i++ {
		n := min(65536, len(body)-t.at-gcm.NonceSize()-gcm.Overhead())
		nonce := t.field(fmt.Sprintf("Nonce %d", i), gcm.NonceSize(), "Random GCM input")
		from := t.at
		t.field(fmt.Sprintf("Ciphertext %d", i), n, "Encrypted piece")
		ad := binary.BigEndian.AppendUint64(nil, uint64(i))
		var last byte
		if t.at+gcm.Overhead() == len(body) {
			last = 1
		}
		t.field(fmt.Sprintf("GCM tag %d", i), gcm.Overhead(), fmt.Sprintf("Checks index %d, last %d", i, last))
		plain, err = gcm.Open(plain, nonce, body[from:t.at], append(ad, last))
		if err != nil {
			return nil, err
		}
	}
	t.field("ML-DSA-65", mldsa.MLDSA65SignatureSize, "First signature on T")
	t.field("Ed25519", ed25519.SignatureSize, "Second signature on T")
	fmt.Fprintf(t, "\n1. SHA-512 covers the first %d bytes (B). Both signatures verify the labelled message T.\n", len(body))
	fmt.Fprintf(t, "2. HPKE uses enc to unwrap F. Its %d bytes of info bind the version, role, suite and recipient ID.\n", len(info))
	fmt.Fprintf(t, "3. HKDF derives the header key from F. HMAC over all %d header bytes matches M.\n", len(header))
	fmt.Fprintln(t, "4. HKDF uses F and M for the payload key. AES-256-GCM opens each record with its nonce, index and last flag.")
	fmt.Fprintln(t)
	return plain, nil
}

func verify(public string, body, signature []byte) error {
	raw, err := keyBytes(public)
	if err != nil {
		return err
	}
	const label = "COMPSIG-MLDSA65-Ed25519-SHA512"
	const context = version + " file"
	digest := sha512.Sum512(body)
	message := []byte("CompositeAlgorithmSignatures2025" + label)
	message = append(message, byte(len(context)))
	message = append(message, context...)
	message = append(message, digest[:]...)

	params := mldsa.MLDSA65()
	pk, err := mldsa.NewPublicKey(params, raw[:params.PublicKeySize()])
	if err != nil {
		return err
	}
	if err := mldsa.Verify(pk, message, signature[:params.SignatureSize()], &mldsa.Options{Context: label}); err != nil {
		return err
	}
	if !ed25519.Verify(raw[params.PublicKeySize():], message, signature[params.SignatureSize():]) {
		return errors.New("Ed25519 check failed")
	}
	return nil
}

func payloadCipher(secret string, info, entry, header, tag []byte) (cipher.AEAD, error) {
	seed, err := keyBytes(secret)
	if err != nil {
		return nil, err
	}
	key, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	fileKey, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info, entry)
	if err != nil {
		return nil, err
	}
	headerKey, err := hkdf.Key(sha256.New, fileKey, nil, version+" header", 32)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, headerKey)
	mac.Write(header)
	computed := mac.Sum(nil)
	payload, err := hkdf.Key(sha256.New, fileKey, nil, version+" payload"+string(computed), 32)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(tag, computed) {
		return nil, errors.New("header tag mismatch")
	}
	block, err := aes.NewCipher(payload)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
