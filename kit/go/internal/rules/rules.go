// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package rules holds the few things that more than one module needs: the
// kinds of error, the range of a number and the form of a purpose name.
package rules

import "fmt"

// Version starts every text that separates one use of a hash or key from
// another.
const Version = "hybrid-file-crypto/v0"

// MaxNumber caps versions and times at JavaScript's largest safe integer.
const MaxNumber = 1<<53 - 1

// MaxPurposeLength is the longest purpose name in bytes.
const MaxPurposeLength = 63

// Kind says what sort of thing went wrong.
type Kind string

// The first five kinds come from section 7 of the specification. The other
// three are for mistakes made before a file is looked at.
const (
	TooLarge    Kind = "too-large"
	BadFile     Kind = "bad-file"
	NotAllowed  Kind = "not-allowed"
	NoKey       Kind = "no-key"
	Failed      Kind = "failed"
	BadKey      Kind = "bad-key"
	BadPolicy   Kind = "bad-policy"
	BadArgument Kind = "bad-argument"
)

// Error is a kind and one plain sentence.
type Error struct {
	Kind    Kind
	Message string
}

func (e *Error) Error() string { return string(e.Kind) + ": " + e.Message }

// Errorf makes an Error. Callers never put a secret, or the text of a key, in
// the arguments.
func Errorf(kind Kind, format string, args ...any) *Error {
	return &Error{Kind: kind, Message: fmt.Sprintf(format, args...)}
}

// MaxNow is the last second of the year 9999. Above it, a caller has most
// likely given milliseconds, and a file from the future would look old.
const MaxNow = 253402300799

// ValidNumber reports whether n can be a version or a time.
func ValidNumber(n uint64) bool { return n >= 1 && n <= MaxNumber }

// ValidPurpose reports whether name can be the name of a purpose.
func ValidPurpose(name string) bool {
	if len(name) < 1 || len(name) > MaxPurposeLength {
		return false
	}
	for i := range len(name) {
		c := name[i]
		letterOrDigit := c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		punctuation := c == '.' || c == '_' || c == '-'
		if !letterOrDigit && (i == 0 || !punctuation) {
			return false
		}
	}
	return true
}
