// SPDX-License-Identifier: Apache-2.0 OR MIT

package format

import (
	"bytes"
	"math"
	"testing"
)

// The lengths of suite 1, and a tiny made-up suite 9 that lets the fuzzer reach
// the recipients and records with short inputs.
func testLayouts(suite uint16) (Layout, bool) {
	switch suite {
	case 1:
		return Layout{Encapsulation: 1120, Tag: 32, Signature: 3373}, true
	case 9:
		return Layout{Encapsulation: 2, Tag: 4, Signature: 5}, true
	}
	return Layout{}, false
}

func sample(suite uint16, signed bool, recipients int, last int) []byte {
	l, _ := testLayouts(suite)
	h := Header{Suite: suite, PolicyVersion: 1, Time: 1, Purpose: "archive", Signed: signed}
	for i := range recipients {
		r := Recipient{Enc: make([]byte, l.Encapsulation), Wrapped: make([]byte, WrappedSize)}
		r.ID[0] = byte(i + 1)
		h.Recipients = append(h.Recipients, r)
	}
	out := append(AppendHeader(nil, &h), make([]byte, l.Tag+last)...)
	if signed {
		out = append(out, make([]byte, l.Signature)...)
	}
	return out
}

func FuzzParse(f *testing.F) {
	for _, suite := range []uint16{1, 9} {
		f.Add(sample(suite, false, 1, 28))
		f.Add(sample(suite, true, 2, 29))
	}
	f.Add(sample(9, false, 1, 65564+29))
	f.Fuzz(func(t *testing.T, data []byte) {
		before := bytes.Clone(data)
		file, err := Parse(data, testLayouts)
		if !bytes.Equal(before, data) {
			t.Fatal("the parser changed its input")
		}
		if err != nil {
			return
		}
		// Every byte belongs to exactly one part, and writing gives the same.
		again := AppendHeader(nil, &file.Header)
		if !bytes.Equal(again, file.HeaderBytes) {
			t.Fatal("the header does not come back")
		}
		again = append(again, file.Tag...)
		for _, r := range file.Records {
			again = append(again, r...)
		}
		if !bytes.Equal(again, file.Body) || !bytes.Equal(append(again, file.Signature...), data) {
			t.Fatal("the parts do not add up to the file")
		}
		if n := file.PlaintextLength(); n < 0 || Pieces(n) != int64(len(file.Records)) {
			t.Fatalf("%d bytes in %d records", n, len(file.Records))
		}
	})
}

func TestSizeLimits(t *testing.T) {
	for _, c := range []struct{ limit, want int64 }{
		{1, 1 + 28 + 131072},
		{65536, 65536 + 28 + 131072},
		{65537, 65537 + 2*28 + 131072},
		{MaxPlaintext, MaxPlaintext + 65536*28 + 131072},
	} {
		if got := MaxFile(c.limit); got != c.want {
			t.Errorf("limit %d: got %d, want %d", c.limit, got, c.want)
		}
	}
}

// Check the full format even where a slice cannot span 4 GiB.
func TestTooManyRecords(t *testing.T) {
	const full = PieceSize + RecordOverhead
	const largest int64 = MaxRecords * full
	for _, c := range []struct {
		size int64
		want int // zero means the length is invalid
	}{
		{0, 0}, {RecordOverhead, 1}, {full, 1}, {full + RecordOverhead, 0},
		{full + RecordOverhead + 1, 2}, {math.MaxInt32, 32755},
		{largest, MaxRecords}, {largest + RecordOverhead + 1, 0}, {math.MaxInt64, 0},
	} {
		if n, err := recordCount(c.size); n != c.want || (err != nil) != (c.want == 0) {
			t.Errorf("%d bytes: got %d, %v, want %d", c.size, n, err, c.want)
		}
	}
}
