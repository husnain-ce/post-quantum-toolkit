// SPDX-License-Identifier: Apache-2.0 OR MIT

package suites

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"encoding/binary"
	"hash"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/rules"
)

// schedule turns a file key into the header tag and the payload key. The suite
// gives the hash.
type schedule struct {
	hash func() hash.Hash
}

func (s schedule) Derive(fileKey, header []byte) (tag []byte, records *Records, err error) {
	tag, payloadKey, err := s.keys(fileKey, header)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(payloadKey)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, nil, err
	}
	return tag, &Records{aead: aead}, nil
}

func (s schedule) keys(fileKey, header []byte) (tag, payloadKey []byte, err error) {
	headerKey, err := hkdf.Key(s.hash, fileKey, nil, rules.Version+" header", 32)
	if err != nil {
		return nil, nil, err
	}
	mac := hmac.New(s.hash, headerKey)
	mac.Write(header)
	tag = mac.Sum(nil)
	payloadKey, err = hkdf.Key(s.hash, fileKey, nil, rules.Version+" payload"+string(tag), 32)
	return tag, payloadKey, err
}

// SameTag compares two header tags in constant time.
func SameTag(a, b []byte) bool { return hmac.Equal(a, b) }

// Records encrypts and decrypts the pieces of one file. The nonce is random and
// stands before the ciphertext, which is the layout the library writes.
type Records struct {
	aead cipher.AEAD
}

// Seal appends the record for one piece to dst.
func (r *Records) Seal(dst, piece []byte, index uint64, last bool) []byte {
	return r.aead.Seal(dst, nil, piece, position(index, last))
}

// Open appends the piece inside a record to dst.
func (r *Records) Open(dst, record []byte, index uint64, last bool) ([]byte, error) {
	return r.aead.Open(dst, nil, record, position(index, last))
}

// position binds a record to its place, so that records cannot be reordered and
// a file cannot be cut short at a record border.
func position(index uint64, last bool) []byte {
	ad := binary.BigEndian.AppendUint64(make([]byte, 0, 9), index)
	if last {
		return append(ad, 1)
	}
	return append(ad, 0)
}
