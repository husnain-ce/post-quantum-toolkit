// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package format turns bytes into fields and fields into bytes. It holds no
// secret and calls no cryptography, so a mistake in here cannot leak a key.
package format

import (
	"encoding/binary"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/rules"
)

const (
	magic = "HFC"

	IDSize      = 32
	WrappedSize = 48

	// PieceSize is the plaintext in every record but the last.
	PieceSize = 65536
	// RecordOverhead is the nonce and the tag of a record.
	RecordOverhead = 12 + 16

	MaxRecords    = 65536
	MaxRecipients = 64

	// MaxPlaintext is the most that a file can hold.
	MaxPlaintext int64 = MaxRecords * PieceSize

	// headroom covers the header and the signature in the limit on a file.
	headroom = 131072
)

// Layout gives the lengths that depend on the suite.
type Layout struct {
	Encapsulation int
	Tag           int
	Signature     int
}

// Recipient is one entry of the header.
type Recipient struct {
	ID      [IDSize]byte
	Enc     []byte
	Wrapped []byte
}

// Header holds the fields before the tag.
type Header struct {
	Suite         uint16
	PolicyID      [IDSize]byte
	PolicyVersion uint64
	Time          uint64
	Purpose       string
	Signed        bool
	SignerID      [IDSize]byte
	Recipients    []Recipient
}

// File is a file cut into its parts. All slices point into the input.
type File struct {
	Header      Header
	HeaderBytes []byte
	Tag         []byte
	Records     [][]byte
	// Body is everything that a signature covers.
	Body      []byte
	Signature []byte
}

// PlaintextLength follows from the records alone.
func (f *File) PlaintextLength() int64 {
	var n int64
	for _, r := range f.Records {
		n += int64(len(r) - RecordOverhead)
	}
	return n
}

// Pieces is the number of records for a plaintext. An empty one has one.
func Pieces(plaintext int64) int64 {
	return max(1, (plaintext+PieceSize-1)/PieceSize)
}

// MaxFile is the longest file that a reader with this limit looks at.
func MaxFile(plaintextLimit int64) int64 {
	return plaintextLimit + RecordOverhead*Pieces(plaintextLimit) + headroom
}

// AppendHeader writes the header. The caller has checked the fields.
func AppendHeader(dst []byte, h *Header) []byte {
	dst = append(dst, magic...)
	dst = append(dst, 0)
	dst = binary.BigEndian.AppendUint16(dst, h.Suite)
	dst = append(dst, h.PolicyID[:]...)
	dst = binary.BigEndian.AppendUint64(dst, h.PolicyVersion)
	dst = binary.BigEndian.AppendUint64(dst, h.Time)
	dst = append(dst, byte(len(h.Purpose)))
	dst = append(dst, h.Purpose...)
	if h.Signed {
		dst = append(dst, 1)
		dst = append(dst, h.SignerID[:]...)
	} else {
		dst = append(dst, 0)
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(h.Recipients)))
	for _, r := range h.Recipients {
		dst = append(dst, r.ID[:]...)
		dst = append(dst, r.Enc...)
		dst = append(dst, r.Wrapped...)
	}
	return dst
}

func bad(message string) error { return rules.Errorf(rules.BadFile, "%s", message) }
