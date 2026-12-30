// SPDX-License-Identifier: Apache-2.0 OR MIT

package format

import (
	"bytes"
	"encoding/binary"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/rules"
)

// cursor reads from the front of a slice. After the first short read it stays
// broken and gives only zeros, so the parser can check once per group of
// fields.
type cursor struct {
	rest   []byte
	broken bool
}

func (c *cursor) take(n int) []byte {
	if c.broken || n > len(c.rest) {
		c.broken = true
		return nil
	}
	out := c.rest[:n:n]
	c.rest = c.rest[n:]
	return out
}

func (c *cursor) u8() byte {
	if b := c.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (c *cursor) u16() uint16 {
	if b := c.take(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

func (c *cursor) u64() uint64 {
	if b := c.take(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func (c *cursor) id() (id [IDSize]byte) {
	copy(id[:], c.take(IDSize))
	return id
}

const cutShort = "The file ends too early. It may be damaged or cut short."

// Parse reads the structure of a file. layouts tells the lengths for a suite
// number, or false if there is no such suite.
func Parse(file []byte, layouts func(suite uint16) (Layout, bool)) (*File, error) {
	c := &cursor{rest: file}
	f := &File{}
	if string(c.take(len(magic))) != magic {
		return nil, bad("This is not an HFC file.")
	}
	if version := c.take(1); version == nil || version[0] != 0 {
		return nil, bad("This version of the format is not known. A later release may read it.")
	}
	f.Header.Suite = c.u16()
	layout, known := layouts(f.Header.Suite)
	if c.broken || !known {
		return nil, bad("The file names a suite that does not exist.")
	}
	if err := parseFields(c, &f.Header); err != nil {
		return nil, err
	}
	if err := parseRecipients(c, &f.Header, layout.Encapsulation); err != nil {
		return nil, err
	}
	f.HeaderBytes = file[:len(file)-len(c.rest)]
	f.Tag = c.take(layout.Tag)
	if c.broken {
		return nil, bad(cutShort)
	}

	records := c.rest
	f.Body = file
	if f.Header.Signed {
		if len(records) < layout.Signature {
			return nil, bad(cutShort)
		}
		f.Body = file[:len(file)-layout.Signature]
		f.Signature = file[len(f.Body):]
		records = records[:len(records)-layout.Signature]
	}
	var err error
	f.Records, err = splitRecords(records)
	return f, err
}

func parseFields(c *cursor, h *Header) error {
	h.PolicyID = c.id()
	h.PolicyVersion = c.u64()
	h.Time = c.u64()
	h.Purpose = string(c.take(int(c.u8())))
	signed := c.u8()
	if c.broken {
		return bad(cutShort)
	}
	if !rules.ValidNumber(h.PolicyVersion) || !rules.ValidNumber(h.Time) {
		return bad("The policy version or the time in the file is out of range.")
	}
	if !rules.ValidPurpose(h.Purpose) {
		return bad("The purpose in the file is not a valid name.")
	}
	if signed > 1 {
		return bad("The file does not say clearly whether it is signed.")
	}
	h.Signed = signed == 1
	if h.Signed {
		h.SignerID = c.id()
	}
	return nil
}

func parseRecipients(c *cursor, h *Header, encSize int) error {
	count := int(c.u16())
	if c.broken {
		return bad(cutShort)
	}
	if count < 1 || count > MaxRecipients {
		return bad("A file has 1 to 64 recipients, and this one has another number.")
	}
	h.Recipients = make([]Recipient, count)
	for i := range h.Recipients {
		r := &h.Recipients[i]
		r.ID = c.id()
		r.Enc = c.take(encSize)
		r.Wrapped = c.take(WrappedSize)
		if c.broken {
			return bad(cutShort)
		}
		if i > 0 && bytes.Compare(h.Recipients[i-1].ID[:], r.ID[:]) >= 0 {
			return bad("The recipients in the file are not in rising order.")
		}
	}
	return nil
}

// Round up without adding to a possibly full machine word. Only the
// record count, bounded by 65536, has to fit in an int.
func recordCount(size int64) (int, error) {
	const full = PieceSize + RecordOverhead
	if size < RecordOverhead {
		return 0, bad(cutShort)
	}
	count := 1 + (size-1)/full
	if count > MaxRecords {
		return 0, bad("The file has more records than the format allows.")
	}
	if count > 1 && size-(count-1)*full <= RecordOverhead {
		return 0, bad(cutShort)
	}
	return int(count), nil
}

func splitRecords(b []byte) ([][]byte, error) {
	count, err := recordCount(int64(len(b)))
	if err != nil {
		return nil, err
	}
	records := make([][]byte, count)
	for i := range records {
		n := min(PieceSize+RecordOverhead, len(b))
		records[i], b = b[:n:n], b[n:]
	}
	return records, nil
}
