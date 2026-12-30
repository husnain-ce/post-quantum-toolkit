// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package policy reads the text that says which suites a program may write and
// read for each purpose, and answers questions about it.
package policy

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/rules"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

const (
	maxText     = 65536
	maxPurposes = 256

	// maxAhead is how far the time in a file may be in front of the clock.
	maxAhead = 300
)

// Purpose is what the policy allows for one kind of file.
type Purpose struct {
	Name       string
	Write      suites.Suite
	Read       []suites.Suite
	Signed     bool
	MinVersion uint64
}

// Policy is a checked policy.
type Policy struct {
	ID       [32]byte
	Version  uint64
	purposes []Purpose
}

// New makes version 1 of a policy with one purpose and a fresh ID.
func New(purpose string, suite suites.Suite, signed bool) (*Policy, error) {
	if !rules.ValidPurpose(purpose) {
		return nil, rules.Errorf(rules.BadArgument, "The purpose is not a valid name. Use a-z, 0-9, '.', '_' and '-', at most 63.")
	}
	return &Policy{
		ID:      [32]byte(suites.Random(32)),
		Version: 1,
		purposes: []Purpose{{
			Name: purpose, Write: suite, Read: []suites.Suite{suite}, Signed: signed, MinVersion: 1,
		}},
	}, nil
}

// Find returns the rules for a purpose.
func (p *Policy) Find(purpose string) (*Purpose, error) {
	i := slices.IndexFunc(p.purposes, func(x Purpose) bool { return x.Name == purpose })
	if i < 0 {
		return nil, notAllowed("The policy does not know this purpose.")
	}
	return &p.purposes[i], nil
}

// SignsAny reports whether at least one purpose is signed.
func (p *Policy) SignsAny() bool {
	return slices.ContainsFunc(p.purposes, func(x Purpose) bool { return x.Signed })
}

// Claims are the fields of a file that the policy judges.
type Claims struct {
	Suite         uint16
	PolicyID      [32]byte
	PolicyVersion uint64
	Time          uint64
	Purpose       string
	Signed        bool
}

// Allow returns nil if a file with these claims may be read for the purpose at
// the time now.
func (p *Policy) Allow(purpose string, c Claims, now uint64) error {
	rule, err := p.Find(purpose)
	switch {
	case err != nil:
		return err
	case c.Purpose != purpose:
		return notAllowed("The file was made for another purpose.")
	case c.PolicyID != p.ID:
		return notAllowed("The file was made under another policy.")
	case !slices.ContainsFunc(rule.Read, func(s suites.Suite) bool { return s.Number() == c.Suite }):
		return notAllowed("The policy does not allow reading this suite.")
	case c.PolicyVersion < rule.MinVersion:
		return notAllowed("The file was made under a policy version that is no longer accepted.")
	case c.PolicyVersion > p.Version:
		return notAllowed("The file was made under a later version of the policy. Update the policy.")
	case c.Time > now+maxAhead:
		return notAllowed("The time in the file is in the future. Check the clock of this computer.")
	case rule.Signed && !c.Signed:
		return notAllowed("The policy asks for a signature, and the file has none.")
	case !rule.Signed && c.Signed:
		return notAllowed("The file is signed, and the policy says that signatures are not checked here.")
	}
	return nil
}

// Text is the policy as a document.
func (p *Policy) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "hfc0 policy\nid %s\nversion %d\n", hex.EncodeToString(p.ID[:]), p.Version)
	for _, r := range p.purposes {
		names := make([]string, len(r.Read))
		for i, s := range r.Read {
			names[i] = s.Name()
		}
		signed := "no"
		if r.Signed {
			signed = "yes"
		}
		fmt.Fprintf(&b, "purpose %s write=%s read=%s signed=%s min-version=%d\n",
			r.Name, r.Write.Name(), strings.Join(names, ","), signed, r.MinVersion)
	}
	return b.String()
}

func notAllowed(message string) error { return rules.Errorf(rules.NotAllowed, "%s", message) }
