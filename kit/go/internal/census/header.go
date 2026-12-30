// SPDX-License-Identifier: Apache-2.0 OR MIT

package census

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/format"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

type buffer []byte

func headerBuffer() buffer {
	// Enough for the longest header, tag, signature and two records.
	return make(buffer, format.MaxFile(2*format.PieceSize))
}

// read asks for exactly the fields needed to frame H in SPEC section 5.
// No buffering or read-ahead. Even a key file only contributes its magic.
// Only format.Parse decides whether to accept the resulting header.
func (b buffer) read(r io.Reader, size int64) (*File, error) {
	if size < 3 {
		return nil, nil
	}
	if _, err := io.ReadFull(r, b[:3]); err != nil {
		return nil, err
	}
	if string(b[:3]) != "HFC" {
		return nil, nil
	}
	n := 3
	take := func(count int) error {
		if count > len(b)-n {
			return errors.New("header exceeds the format limit")
		}
		_, err := io.ReadFull(r, b[n:n+count])
		n += count
		return err
	}
	if err := take(1 + 2); err != nil {
		return nil, err
	}
	s, ok := suites.ByNumber(binary.BigEndian.Uint16(b[4:6]))
	if b[3] != 0 || !ok {
		return nil, errors.New("unknown HFC version or suite")
	}
	if err := take(format.IDSize + 8 + 8 + 1); err != nil {
		return nil, err
	}
	if err := take(int(b[n-1]) + 1); err != nil {
		return nil, err
	}
	lengths := s.Sizes()
	tail := lengths.Tag
	switch b[n-1] {
	case 0:
	case 1:
		if err := take(format.IDSize); err != nil {
			return nil, err
		}
		tail += lengths.Signature
	default:
		return nil, errors.New("invalid signed flag")
	}
	if err := take(2); err != nil {
		return nil, err
	}
	count := int(binary.BigEndian.Uint16(b[n-2 : n]))
	if count < 1 || count > format.MaxRecipients {
		return nil, errors.New("invalid recipient count")
	}
	if err := take(count * (format.IDSize + lengths.Encapsulation + format.WrappedSize)); err != nil {
		return nil, err
	}

	// Parse expects a whole slice. It only inspects lengths after H, so
	// reserve unread stand-ins for the tag, records and signature. Strip
	// redundant full records, retaining one before the last if present.
	// This preserves the rule that only a single record may be empty.
	const full = format.PieceSize + format.RecordOverhead
	records := size - int64(n+tail)
	if records < 1 || records > int64(full)*format.MaxRecords {
		return nil, errors.New("invalid length for HFC records")
	}
	if records > full {
		records = full + 1 + (records-1)%full
	}
	end := n + tail + int(records)
	if end > len(b) {
		return nil, errors.New("file layout exceeds the format limit")
	}
	parsed, err := format.Parse(b[:end], func(num uint16) (format.Layout, bool) {
		return format.Layout{Encapsulation: lengths.Encapsulation, Tag: lengths.Tag, Signature: lengths.Signature}, num == s.Number()
	})
	if err != nil {
		return nil, err
	}
	if len(parsed.HeaderBytes) != n {
		return nil, errors.New("inconsistent HFC header length")
	}
	h := parsed.Header
	f := &File{
		Suite: s.Name(), Bytes: size, Time: h.Time, Policy: Policy{hex.EncodeToString(h.PolicyID[:]), h.PolicyVersion},
		Recipients: make([]string, len(h.Recipients)),
	}
	if h.Signed {
		f.Signer = hex.EncodeToString(h.SignerID[:])
	}
	for i, entry := range h.Recipients {
		f.Recipients[i] = hex.EncodeToString(entry.ID[:])
	}
	return f, nil
}
