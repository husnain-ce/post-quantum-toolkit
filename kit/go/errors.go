// SPDX-License-Identifier: Apache-2.0 OR MIT

package hfc

import (
	"errors"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/rules"
)

// Kind says what sort of error it is. The kinds are the same in all libraries.
type Kind string

const (
	// TooLarge means that the data is over the limit.
	TooLarge Kind = "too-large"
	// BadFile means that the bytes do not have the structure of a file.
	BadFile Kind = "bad-file"
	// NotAllowed means that the policy or the list of trusted signers says no.
	NotAllowed Kind = "not-allowed"
	// NoKey means that the file was made for other keys.
	NoKey Kind = "no-key"
	// Failed means that a cryptographic check did not hold. The error does not
	// say which one.
	Failed Kind = "failed"
	// BadKey means that the text is not a valid key of the kind asked for.
	BadKey Kind = "bad-key"
	// BadPolicy means that the text is not a valid policy.
	BadPolicy Kind = "bad-policy"
	// BadArgument means that the call itself is wrong.
	BadArgument Kind = "bad-argument"
)

// Error is the type of every error that this package returns.
type Error struct {
	Kind Kind
	// Message is one plain sentence or two. It contains no secret.
	Message string
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	return "hfc: " + e.Message
}

// KindOf returns the kind of an error from this package, also if it is
// wrapped, and "" for any other error.
func KindOf(err error) Kind {
	if e, ok := errors.AsType[*Error](err); ok && e != nil {
		return e.Kind
	}
	return ""
}

// public turns an error of the inner packages into one that users can see.
func public(err error) error {
	if e, ok := errors.AsType[*rules.Error](err); ok {
		return &Error{Kind: Kind(e.Kind), Message: e.Message}
	}
	return err
}

func badArgument(message string) error { return &Error{Kind: BadArgument, Message: message} }
