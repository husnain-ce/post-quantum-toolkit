// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
	"slices"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/keys"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

const (
	v         = "hybrid-file-crypto/v0"
	pieceSize = 65536
)

type entry struct{ id, enc, wrapped []byte }

// recipe describes a file, right or wrong. The writer below fills in every
// value that follows from the others, so a case that changes a header field
// still gets the tag, records and signature that belong to it.
type recipe struct {
	suite         suites.Suite
	start         []byte // magic, version and suite
	policyID      [32]byte
	policyVersion uint64
	time          uint64
	purpose       string
	signedByte    byte
	signerID      []byte
	recipients    []*keys.Public
	plaintext     []byte

	// The hooks change one part before the next part is made from it.
	info    func(suite, id []byte) []byte
	wrap    func(k *keys.Public, info, fileKey []byte) (enc, wrapped []byte)
	entries func([]entry) []entry
	count   func(int) int
	header  func([]byte) []byte
	tag     func([]byte) []byte
	flag    func(i int, last bool) bool
	index   func(i int) int
	records func([][]byte) [][]byte
	sign    func(body []byte) []byte
	file    func([]byte) []byte
	// extraEmpty adds a final record without content.
	extraEmpty bool
}

// built is a file and the values between the steps.
type built struct {
	file, fileKey, header, headerKey, tag, payloadKey, body []byte
	entries                                                 []entry
}

func u16(n int) []byte    { return binary.BigEndian.AppendUint16(nil, uint16(n)) }
func u64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func newHash(s suites.Suite) func() hash.Hash {
	if s.Number() == 1 {
		return sha256.New
	}
	return sha512.New384
}

func apply[T any](hook func(T) T, value T) T {
	if hook == nil {
		return value
	}
	return hook(value)
}

func (r recipe) build() built {
	b := built{fileKey: suites.Random(32)}
	for _, k := range r.recipients {
		b.entries = append(b.entries, r.wrapFor(k, b.fileKey))
	}
	slices.SortFunc(b.entries, func(x, y entry) int { return bytes.Compare(x.id, y.id) })
	b.entries = apply(r.entries, b.entries)
	b.header = apply(r.header, r.headerBytes(b.entries))

	h := newHash(r.suite)
	b.headerKey = must(hkdf.Key(h, b.fileKey, nil, v+" header", 32))
	b.tag = tagFor(r.suite, b.headerKey, b.header)
	b.payloadKey = must(hkdf.Key(h, b.fileKey, nil, v+" payload"+string(b.tag), 32))

	records := apply(r.records, r.seal(b.payloadKey))
	b.body = join(b.header, apply(r.tag, bytes.Clone(b.tag)), join(records...))
	b.file = b.body
	if r.sign != nil {
		b.file = join(b.body, r.sign(b.body))
	}
	b.file = apply(r.file, bytes.Clone(b.file))
	return b
}

func (r recipe) wrapFor(k *keys.Public, fileKey []byte) entry {
	info := join([]byte(v+" recipient"), u16(int(r.suite.Number())), k.ID[:])
	if r.info != nil {
		info = r.info(u16(int(r.suite.Number())), k.ID[:])
	}
	e := entry{id: bytes.Clone(k.ID[:])}
	if r.wrap != nil {
		e.enc, e.wrapped = r.wrap(k, info, fileKey)
		return e
	}
	enc, wrapped, err := r.suite.Wrap(k.Bytes, info, fileKey)
	e.enc, e.wrapped = must(enc, err), wrapped
	return e
}

func (r recipe) headerBytes(entries []entry) []byte {
	start := r.start
	if start == nil {
		start = join([]byte("HFC"), []byte{0}, u16(int(r.suite.Number())))
	}
	h := join(start, r.policyID[:], u64(r.policyVersion), u64(r.time),
		[]byte{byte(len(r.purpose))}, []byte(r.purpose),
		[]byte{r.signedByte}, r.signerID, u16(apply(r.count, len(entries))))
	for _, e := range entries {
		h = join(h, e.id, e.enc, e.wrapped)
	}
	return h
}

func (r recipe) seal(payloadKey []byte) [][]byte {
	gcm := must(cipher.NewGCM(must(aes.NewCipher(payloadKey))))
	var out [][]byte
	rest := r.plaintext
	for i := 0; ; i++ {
		piece := rest[:min(pieceSize, len(rest))]
		rest = rest[len(piece):]
		last := len(rest) == 0
		position, final := i, last
		if r.index != nil {
			position = r.index(i)
		}
		if r.flag != nil {
			final = r.flag(i, last)
		}
		out = append(out, sealOne(gcm, piece, position, final))
		if last && r.extraEmpty {
			out = append(out, sealOne(gcm, nil, i+1, true))
		}
		if last {
			return out
		}
	}
}

func sealOne(gcm cipher.AEAD, piece []byte, position int, final bool) []byte {
	ad := append(u64(uint64(position)), 0)
	if final {
		ad[8] = 1
	}
	nonce := suites.Random(12)
	return gcm.Seal(nonce, nonce, piece, ad)
}

func tagFor(s suites.Suite, headerKey, header []byte) []byte {
	mac := hmac.New(newHash(s), headerKey)
	mac.Write(header)
	return mac.Sum(nil)
}
