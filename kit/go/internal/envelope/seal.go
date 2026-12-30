// SPDX-License-Identifier: Apache-2.0 OR MIT

package envelope

import (
	"bytes"
	"math"
	"slices"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/format"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/keys"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/policy"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/rules"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

// MaxRecipients bounds the list before the public API takes a copy.
const MaxRecipients = format.MaxRecipients

// WriteRequest is everything a writer needs besides the plaintext. Signer is
// nil if the purpose is not signed.
type WriteRequest struct {
	Policy     *policy.Policy
	Purpose    string
	Recipients []*keys.Public
	Signer     *keys.Secret
	Limit      int64
	Now        uint64
}

// Seal follows section 5 of the specification.
func Seal(plaintext []byte, r WriteRequest) ([]byte, error) {
	if err := checkCall(r.Policy, r.Now, r.Limit); err != nil {
		return nil, err
	}
	rule, err := r.Policy.Find(r.Purpose)
	if err != nil {
		return nil, err
	}
	suite := rule.Write
	recipients, err := sortRecipients(r.Recipients, suite)
	if err != nil {
		return nil, err
	}
	if err := checkSigner(r.Signer, suite, rule.Signed); err != nil {
		return nil, err
	}
	if int64(len(plaintext)) > r.Limit {
		return nil, tooLarge(r.Limit)
	}

	h := format.Header{
		Suite: suite.Number(), PolicyID: r.Policy.ID, PolicyVersion: r.Policy.Version,
		Time: r.Now, Purpose: r.Purpose, Signed: rule.Signed,
	}
	if rule.Signed {
		h.SignerID = r.Signer.Public.ID
	}
	fileKey := suites.Random(suites.FileKeySize)
	for _, k := range recipients {
		enc, wrapped, err := suite.Wrap(k.Bytes, recipientInfo(suite, k.ID), fileKey)
		if err != nil {
			// The keys were checked when they were read, so what is left is a
			// key whose X25519 result is all zero.
			return nil, rules.Errorf(rules.Failed, "The file key could not be encrypted for one of the recipients. Ask for another key.")
		}
		h.Recipients = append(h.Recipients, format.Recipient{ID: k.ID, Enc: enc, Wrapped: wrapped})
	}
	return finish(plaintext, &h, suite, fileKey, r.Signer)
}

// finish writes the bytes. It reserves the whole file at once, so the time
// stays in proportion to the size.
func finish(plaintext []byte, h *format.Header, suite suites.Suite, fileKey []byte, signer *keys.Secret) ([]byte, error) {
	header := format.AppendHeader(nil, h)
	tag, records, err := suite.Derive(fileKey, header)
	if err != nil {
		return nil, failedToWrite()
	}
	fixed := len(header) + len(tag)
	if h.Signed {
		fixed += suite.Sizes().Signature
	}
	total, sizeErr := sealedSize(int64(len(plaintext)), fixed, math.MaxInt)
	if sizeErr != nil {
		return nil, sizeErr
	}
	out := make([]byte, 0, total)
	out = append(out, header...)
	out = append(out, tag...)
	pieces := int(format.Pieces(int64(len(plaintext))))
	for i := range pieces {
		n := min(len(plaintext), format.PieceSize)
		out = records.Seal(out, plaintext[:n], uint64(i), i == pieces-1)
		plaintext = plaintext[n:]
	}
	if !h.Signed {
		return out, nil
	}
	signature, err := suite.Sign(signer.Seed(), out)
	if err != nil {
		return nil, failedToWrite()
	}
	return append(out, signature...), nil
}

// On 32-bit systems the plaintext may fit in a slice while the file does not.
func sealedSize(plain int64, fixed int, maxBytes int64) (int64, *rules.Error) {
	total := plain + format.Pieces(plain)*format.RecordOverhead + int64(fixed)
	if total > maxBytes {
		return 0, rules.Errorf(rules.TooLarge, "Split the input because the encrypted file is too large for this system.")
	}
	return total, nil
}

func sortRecipients(in []*keys.Public, suite suites.Suite) ([]*keys.Public, error) {
	if len(in) < 1 || len(in) > format.MaxRecipients {
		return nil, badArgument("Give 1 to 64 encryption keys.")
	}
	out := slices.Clone(in)
	for _, k := range out {
		if k.Suite != suite {
			return nil, badArgument("An encryption key belongs to another suite than the one this purpose writes: " + suite.Name() + ".")
		}
	}
	slices.SortFunc(out, func(a, b *keys.Public) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	for i := 1; i < len(out); i++ {
		if out[i-1].ID == out[i].ID {
			return nil, badArgument("The same encryption key was given twice.")
		}
	}
	return out, nil
}

func checkSigner(signer *keys.Secret, suite suites.Suite, wanted bool) error {
	switch {
	case wanted && signer == nil:
		return badArgument("The policy asks for a signature. Give a signing key.")
	case !wanted && signer != nil:
		return badArgument("The policy does not sign this purpose. Leave the signing key out.")
	case wanted && signer.Public.Suite != suite:
		return badArgument("The signing key belongs to another suite than the one this purpose writes: " + suite.Name() + ".")
	}
	return nil
}
