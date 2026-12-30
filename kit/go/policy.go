// SPDX-License-Identifier: Apache-2.0 OR MIT

package hfc

import "github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/policy"

// Policy says which suites a program may write and read for each purpose.
type Policy struct{ policy *policy.Policy }

// NewPolicy makes a policy with a fresh ID and one purpose, which writes and
// reads the one suite. Store [Policy.String] for subsequent runs. To change
// the rules, keep the ID, increment the version and call [ParsePolicy].
func NewPolicy(purpose, suite string, signed bool) (*Policy, error) {
	s, err := findSuite(suite)
	if err != nil {
		return nil, err
	}
	p, err := policy.New(purpose, s, signed)
	if err != nil {
		return nil, public(err)
	}
	return &Policy{p}, nil
}

// ParsePolicy reads a UTF-8 document up to 65536 bytes with LF line endings.
// It cannot tell whether a previous version has been restored.
func ParsePolicy(text string) (*Policy, error) {
	p, err := policy.Parse(text)
	if err != nil {
		return nil, public(err)
	}
	return &Policy{p}, nil
}

// ID returns the ID, which stays the same in every version of the policy.
func (p *Policy) ID() ID {
	if inner(p) == nil {
		return ID{}
	}
	return p.policy.ID
}

// Version returns the highest policy version accepted when opening a file.
func (p *Policy) Version() uint64 {
	if inner(p) == nil {
		return 0
	}
	return p.policy.Version
}

// String returns the policy as a document, without the comments it had.
func (p *Policy) String() string {
	if inner(p) == nil {
		return "[empty policy]"
	}
	return p.policy.Text()
}

// SignsAny reports whether at least one purpose is signed. To select keys
// for an individual operation, use [Policy.RequiresSignature].
func (p *Policy) SignsAny() bool {
	if inner(p) == nil {
		return false
	}
	return p.policy.SignsAny()
}

// RequiresSignature reports whether this purpose requires a signature.
// An unknown purpose returns [NotAllowed]. Check the error before choosing keys.
func (p *Policy) RequiresSignature(purpose string) (bool, error) {
	if p == nil || p.policy == nil {
		return false, badArgument("Give a policy.")
	}
	rule, err := p.policy.Find(purpose)
	if err != nil {
		return false, public(err)
	}
	return rule.Signed, nil
}
