// SPDX-License-Identifier: Apache-2.0 OR MIT

package census

import (
	"bytes"
	"io"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/format"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

// Refuse even a request for a byte past the header.
type headerOnly struct {
	t *testing.T
	b []byte
}

func (r *headerOnly) Read(dst []byte) (int, error) {
	if len(dst) > len(r.b) {
		r.t.Fatalf("asked for %d bytes with just %d header bytes left", len(dst), len(r.b))
	}
	n := copy(dst, r.b)
	r.b = r.b[n:]
	return n, nil
}

func fixture(s suites.Suite, signed bool, count int) (header []byte, tail int64) {
	h := format.Header{
		Suite: s.Number(), Purpose: "archive", PolicyVersion: 7, Time: 77,
		Signed: signed, PolicyID: [32]byte{31},
	}
	for i := range count {
		h.Recipients = append(h.Recipients, format.Recipient{
			ID: [32]byte{byte(i)}, Enc: make([]byte, s.Sizes().Encapsulation), Wrapped: make([]byte, format.WrappedSize),
		})
	}
	tail = int64(s.Sizes().Tag)
	if signed {
		tail += int64(s.Sizes().Signature)
	}
	return format.AppendHeader(nil, &h), tail
}

func TestHeaderStopsBeforeTag(t *testing.T) {
	scratch := headerBuffer()
	for _, s := range suites.All() {
		for _, signed := range []bool{false, true} {
			for _, count := range []int{1, format.MaxRecipients} {
				b, tail := fixture(s, signed, count)
				for _, plaintext := range []int64{0, 1, format.PieceSize, format.PieceSize + 1, format.MaxPlaintext} {
					size := int64(len(b)) + tail + plaintext + format.Pieces(plaintext)*format.RecordOverhead
					r := &headerOnly{t, b}
					f, err := scratch.read(r, size)
					if err != nil || f == nil || len(r.b) != 0 || f.Suite != s.Name() || f.Bytes != size ||
						f.Policy.Version != 7 || f.Time != 77 || len(f.Recipients) != count || (f.Signer != "") != signed {
						t.Fatalf("size %d: %v, %v", size, f, err)
					}
				}
			}
		}
	}
	key := &headerOnly{t, []byte("hfc")}
	if f, err := scratch.read(key, 10000); err != nil || f != nil {
		t.Errorf("key file: %v %v", f, err)
	}
}

func TestHeaderAgreesWithFullParser(t *testing.T) {
	scratch := headerBuffer()
	const full = format.PieceSize + format.RecordOverhead
	for _, s := range suites.All() {
		layout := func(n uint16) (format.Layout, bool) {
			sz := s.Sizes()
			return format.Layout{Encapsulation: sz.Encapsulation, Tag: sz.Tag, Signature: sz.Signature}, n == s.Number()
		}
		h, tail := fixture(s, true, 2)
		for _, records := range []int{0, 1, 27, 28, 29, full, full + 1, full + 28, full + 29, 2 * full, 2*full + 28} {
			all := append(bytes.Clone(h), make([]byte, int(tail)+records)...)
			_, want := format.Parse(all, layout)
			_, got := scratch.read(&headerOnly{t, h}, int64(len(all)))
			if (want == nil) != (got == nil) {
				t.Errorf("record bytes %d, want %v got %v", records, want, got)
			}
		}
		size := int64(len(h)) + tail + 28
		if _, err := scratch.read(bytes.NewReader(h), size+full*format.MaxRecords); err == nil {
			t.Fatal("too many records accepted")
		}
		for _, n := range []int{3, 6, 54, 56, 64, len(h) - 1} {
			if _, err := scratch.read(io.LimitReader(bytes.NewReader(h), int64(n)), size); err == nil {
				t.Errorf("accepted %d header bytes", n)
			}
		}
		for _, pos := range []int{3, 5, 45, 53, 54, 55, 62, 96, len(h) - s.Sizes().Encapsulation - format.WrappedSize - format.IDSize} {
			b := bytes.Clone(h)
			b[pos] = 0
			if pos == 3 {
				b[pos] = 1
			}
			all := append(bytes.Clone(b), make([]byte, tail+28)...)
			_, want := format.Parse(all, layout)
			if _, err := scratch.read(bytes.NewReader(b), size); want == nil || err == nil {
				t.Errorf("bad header at %d: %v, %v", pos, want, err)
			}
		}
	}
}
