// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package envelope puts the steps of writing and reading a file in order. The
// other packages do the work of each step.
package envelope

import (
	"encoding/binary"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/format"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/keys"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/policy"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/rules"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

// recipientInfo ties a wrapped file key to the recipient it was made for.
func recipientInfo(suite suites.Suite, id [32]byte) []byte {
	info := binary.BigEndian.AppendUint16([]byte(rules.Version+" recipient"), suite.Number())
	return append(info, id[:]...)
}

func layouts(number uint16) (format.Layout, bool) {
	suite, ok := suites.ByNumber(number)
	if !ok {
		return format.Layout{}, false
	}
	s := suite.Sizes()
	return format.Layout{Encapsulation: s.Encapsulation, Tag: s.Tag, Signature: s.Signature}, true
}

// MaxFile returns zero for limits the reader would refuse.
func MaxFile(limit int64) int64 {
	if limit < 1 || limit > format.MaxPlaintext {
		return 0
	}
	return format.MaxFile(limit)
}

func checkCall(p *policy.Policy, now uint64, limit int64) error {
	if p == nil {
		return badArgument("Give a policy.")
	}
	if now < 1 || now > rules.MaxNow {
		return badArgument("Give the time in whole seconds since 1970, not in milliseconds.")
	}
	if MaxFile(limit) == 0 {
		return badArgument("The limit on the plaintext must be from 1 byte to 4 GiB.")
	}
	return nil
}

func badArgument(message string) error { return rules.Errorf(rules.BadArgument, "%s", message) }

// failed never says which check it was. An attacker who sends changed files
// could learn from the difference.
func failed() error {
	return rules.Errorf(rules.Failed, "The file could not be verified. It was changed, damaged or made with other keys.")
}

func failedToWrite() error {
	return rules.Errorf(rules.Failed, "This system could not do the cryptography for the suite.")
}

// Header is what a file says about itself.
type Header struct {
	Suite         suites.Suite
	PolicyID      [32]byte
	PolicyVersion uint64
	Time          uint64
	Purpose       string
	Signed        bool
	SignerID      [32]byte
	RecipientIDs  [][32]byte
}

func describe(h *format.Header) *Header {
	suite, _ := suites.ByNumber(h.Suite) // the parser accepts known suites only
	out := &Header{
		Suite: suite, PolicyID: h.PolicyID, PolicyVersion: h.PolicyVersion,
		Time: h.Time, Purpose: h.Purpose, Signed: h.Signed, SignerID: h.SignerID,
	}
	for _, r := range h.Recipients {
		out.RecipientIDs = append(out.RecipientIDs, r.ID)
	}
	return out
}

// Inspect does step 2 of section 7 and nothing else. It decrypts nothing, so it
// takes the limit of the format and not the caller's.
func Inspect(file []byte) (*Header, error) {
	f, err := parse(file, format.MaxPlaintext)
	if err != nil {
		return nil, err
	}
	return describe(&f.Header), nil
}

// A file that passed the check of its length can still hold too much plaintext,
// because that check allows for a large header.
func parse(file []byte, limit int64) (*format.File, error) {
	f, err := format.Parse(file, layouts)
	if err != nil {
		return nil, err
	}
	if f.PlaintextLength() > limit {
		return nil, tooLarge(limit)
	}
	return f, nil
}

// ReadRequest is everything a reader needs besides the file.
type ReadRequest struct {
	Policy  *policy.Policy
	Purpose string
	Key     *keys.Secret
	Trusted []*keys.Public
	Limit   int64
	Now     uint64
}

// Open follows section 7 of the specification, in its order.
func Open(file []byte, r ReadRequest) ([]byte, *Header, error) {
	if err := checkCall(r.Policy, r.Now, r.Limit); err != nil {
		return nil, nil, err
	}
	// A caller who names signers expects a check. Without a signature there is
	// none, and staying silent would mislead.
	if rule, err := r.Policy.Find(r.Purpose); err == nil && !rule.Signed && len(r.Trusted) > 0 {
		return nil, nil, badArgument("The policy does not sign this purpose, so no signer can be checked. Leave the verification keys out.")
	}
	if int64(len(file)) > format.MaxFile(r.Limit) {
		return nil, nil, tooLarge(r.Limit)
	}
	f, err := parse(file, r.Limit)
	if err != nil {
		return nil, nil, err
	}
	h := describe(&f.Header)
	claims := policy.Claims{
		Suite: h.Suite.Number(), PolicyID: h.PolicyID, PolicyVersion: h.PolicyVersion,
		Time: h.Time, Purpose: h.Purpose, Signed: h.Signed,
	}
	if err := r.Policy.Allow(r.Purpose, claims, r.Now); err != nil {
		return nil, nil, err
	}
	if h.Signed {
		if err := checkSignature(f, h, r.Trusted); err != nil {
			return nil, nil, err
		}
	}
	entry := findEntry(f, r.Key)
	if entry == nil {
		return nil, nil, rules.Errorf(rules.NoKey, "The file was not made for this key.")
	}
	plaintext, err := decrypt(f, h.Suite, entry, r.Key)
	if err != nil {
		return nil, nil, err
	}
	return plaintext, h, nil
}

func tooLarge(limit int64) error {
	return rules.Errorf(rules.TooLarge, "The data is larger than the limit of %d bytes. Split it, or raise the limit.", limit)
}

func checkSignature(f *format.File, h *Header, trusted []*keys.Public) error {
	for _, k := range trusted {
		if k.ID != h.SignerID || k.Suite != h.Suite {
			continue
		}
		if h.Suite.Verify(k.Bytes, f.Body, f.Signature) != nil {
			return failed()
		}
		return nil
	}
	return rules.Errorf(rules.NotAllowed, "The signer of the file is not one of the trusted signers.")
}

func findEntry(f *format.File, key *keys.Secret) *format.Recipient {
	if key.Public.Suite.Number() != f.Header.Suite {
		return nil
	}
	for i := range f.Header.Recipients {
		if f.Header.Recipients[i].ID == key.Public.ID {
			return &f.Header.Recipients[i]
		}
	}
	return nil
}

func decrypt(f *format.File, suite suites.Suite, entry *format.Recipient, key *keys.Secret) ([]byte, error) {
	fileKey, err := suite.Unwrap(key.Seed(), recipientInfo(suite, entry.ID), entry.Enc, entry.Wrapped)
	if err != nil {
		return nil, failed()
	}
	tag, records, err := suite.Derive(fileKey, f.HeaderBytes)
	if err != nil || !suites.SameTag(tag, f.Tag) {
		return nil, failed()
	}
	plaintext := make([]byte, 0, f.PlaintextLength())
	for i, record := range f.Records {
		next, err := records.Open(plaintext, record, uint64(i), i == len(f.Records)-1)
		if err != nil {
			clear(plaintext)
			return nil, failed()
		}
		plaintext = next
	}
	return plaintext, nil
}
