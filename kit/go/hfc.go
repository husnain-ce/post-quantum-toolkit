// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package hfc encrypts and optionally signs files for one or more recipients.
// The caller supplies a [Policy] and the expected purpose to [Seal] and [Open].
// Keep the policy and trusted public keys separate from the file.
//
// The format is a draft, version 0. It was reviewed by its authors only, not by
// an outside cryptographer.
//
// Whole files are held in memory, and Open returns nothing before every check
// has passed. Keys and policies can be shared by several goroutines. Keep
// input slices unchanged until the call returns.
package hfc

import (
	"fmt"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/envelope"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/keys"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/policy"
)

// DefaultMaxPlaintext limits plaintext to 256 MiB unless the caller overrides it.
const DefaultMaxPlaintext int64 = 256 << 20

// SealOptions requires a policy, a purpose in it and at least one recipient.
type SealOptions struct {
	Policy  *Policy
	Purpose string
	// To holds 1 to 64 distinct recipients in the purpose's write suite.
	To []*EncryptionKey
	// Sign is needed if the policy signs the purpose, and must be nil if not.
	Sign *SigningKey
	// MaxPlaintext is a limit in bytes, at most 4 GiB. Zero means
	// DefaultMaxPlaintext.
	MaxPlaintext int64
	// Now is the time to write into the file. Zero means the clock.
	Now time.Time
}

// OpenOptions requires a policy, the purpose your application expects and a
// decryption key. Never take the expected purpose from [Inspect].
type OpenOptions struct {
	Policy  *Policy
	Purpose string
	Key     *DecryptionKey
	// Trust must include the signer for a signed purpose. Repeated keys
	// are harmless. For an unsigned purpose leave Trust empty or Open
	// returns [BadArgument].
	Trust []*VerificationKey
	// MaxPlaintext is a limit in bytes, at most 4 GiB. Zero means
	// DefaultMaxPlaintext.
	MaxPlaintext int64
	// Now defaults to the clock. Open allows up to 300 seconds of clock
	// skew into the future and does not detect replays.
	Now time.Time
}

// Header holds the fields at the start of a file.
type Header struct {
	Suite         string
	PolicyID      ID
	PolicyVersion uint64
	Time          time.Time
	Purpose       string
	Signed        bool
	// Signer is the signer ID, or zero if the file is not signed.
	Signer     ID
	Recipients []ID
}

// UnverifiedHeader is a header that anybody could have written. Do not base a
// decision on it.
type UnverifiedHeader Header

// Opened is a file that passed every check. In an unsigned file, that does not
// say who made it.
type Opened struct {
	Plaintext []byte `json:"-" xml:"-"`
	Header    Header
}

// Format keeps the content out of logs, including the detailed %#v form.
// Read Plaintext explicitly to get the bytes.
func (Opened) Format(state fmt.State, verb rune) {
	fmt.Fprint(state, "Opened{plaintext hidden}")
}

// Seal encrypts plaintext for all recipients and signs if the policy requires it.
func Seal(plaintext []byte, o SealOptions) ([]byte, error) {
	if len(o.To) < 1 || len(o.To) > envelope.MaxRecipients {
		return nil, badArgument("Give 1 to 64 encryption keys.")
	}
	r := envelope.WriteRequest{
		Policy: inner(o.Policy), Purpose: o.Purpose, Limit: limit(o.MaxPlaintext), Now: seconds(o.Now),
	}
	for _, k := range o.To {
		if k == nil || k.key == nil {
			return nil, badArgument("One of the encryption keys is missing.")
		}
		r.Recipients = append(r.Recipients, k.key)
	}
	if o.Sign != nil {
		if o.Sign.key == nil {
			return nil, badArgument("The signing key is empty.")
		}
		r.Signer = o.Sign.key
	}
	file, err := envelope.Seal(plaintext, r)
	if err != nil {
		return nil, public(err)
	}
	return file, nil
}

// Open returns the plaintext and header only after all checks pass. If the
// header is signed, Signer identifies the verified key from [OpenOptions.Trust].
// On failure the result is nil. Use [KindOf] to classify the error.
func Open(file []byte, o OpenOptions) (*Opened, error) {
	if o.Key == nil || o.Key.key == nil {
		return nil, badArgument("Give a decryption key.")
	}
	trusted := make([]*keys.Public, 0, len(o.Trust))
	for _, k := range o.Trust {
		if k == nil || k.key == nil {
			return nil, badArgument("One of the verification keys is missing.")
		}
		trusted = append(trusted, k.key)
	}
	plaintext, header, err := envelope.Open(file, envelope.ReadRequest{
		Policy: inner(o.Policy), Purpose: o.Purpose, Key: o.Key.key, Trusted: trusted,
		Limit: limit(o.MaxPlaintext), Now: seconds(o.Now),
	})
	if err != nil {
		return nil, public(err)
	}
	return &Opened{Plaintext: plaintext, Header: convert(header)}, nil
}

// Inspect checks the structure of a file and reads its header, without a key.
// Every field, including the claimed signer, is unverified.
func Inspect(file []byte) (*UnverifiedHeader, error) {
	header, err := envelope.Inspect(file)
	if err != nil {
		return nil, public(err)
	}
	h := UnverifiedHeader(convert(header))
	return &h, nil
}

// MaxFile gives the largest input in bytes that [Open] will consider. Zero
// selects [DefaultMaxPlaintext]. Negative limits and limits above 4 GiB
// return zero. Read up to MaxFile(limit)+1 bytes to detect oversized input.
func MaxFile(maxPlaintext int64) int64 { return envelope.MaxFile(limit(maxPlaintext)) }

func inner(p *Policy) *policy.Policy {
	if p == nil {
		return nil
	}
	return p.policy
}

func limit(n int64) int64 {
	if n == 0 {
		return DefaultMaxPlaintext
	}
	return n
}

func seconds(t time.Time) uint64 {
	if t.IsZero() {
		t = time.Now()
	}
	return uint64(max(0, t.Unix()))
}

func convert(h *envelope.Header) Header {
	out := Header{
		Suite: h.Suite.Name(), PolicyID: h.PolicyID, PolicyVersion: h.PolicyVersion,
		Time: time.Unix(int64(h.Time), 0).UTC(), Purpose: h.Purpose, Signed: h.Signed, Signer: h.SignerID,
	}
	for _, id := range h.RecipientIDs {
		out.Recipients = append(out.Recipients, id)
	}
	return out
}
