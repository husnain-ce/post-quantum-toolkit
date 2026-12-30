// SPDX-License-Identifier: Apache-2.0 OR MIT

package policy

import (
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/rules"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

// Parse reads a policy document.
func Parse(text string) (*Policy, error) {
	if len(text) > maxText {
		return nil, badPolicy(0, "the policy is longer than 65536 bytes")
	}
	if !utf8.ValidString(text) {
		return nil, badPolicy(0, "the policy is not UTF-8 text")
	}
	p := &Policy{}
	seen := 0
	for i, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "\r") {
			return nil, badPolicy(i+1, "lines must end with LF only, without CR")
		}
		if line == "" || line[0] == '#' {
			continue
		}
		if err := p.add(seen, line, i+1); err != nil {
			return nil, err
		}
		seen++
	}
	if len(p.purposes) == 0 {
		return nil, badPolicy(0, "the policy has no purpose")
	}
	return p, nil
}

// add reads one line. seen counts the lines with content before it.
func (p *Policy) add(seen int, line string, number int) error {
	switch seen {
	case 0:
		if line != "hfc0 policy" {
			return badPolicy(number, "the first line must be: hfc0 policy")
		}
	case 1:
		value, ok := strings.CutPrefix(line, "id ")
		id, err := hex.DecodeString(value)
		if !ok || err != nil || len(id) != len(p.ID) || strings.ToLower(value) != value {
			return badPolicy(number, "the second line must be: id, a space and 64 lowercase hex digits")
		}
		p.ID = [32]byte(id)
	case 2:
		value, ok := strings.CutPrefix(line, "version ")
		if !ok {
			return badPolicy(number, "the third line must be: version, a space and a number")
		}
		if p.Version, ok = parseNumber(value); !ok {
			return badPolicy(number, "the version must be a number from 1 to 9007199254740991 with no leading zero")
		}
	default:
		return p.addPurpose(line, number)
	}
	return nil
}

func (p *Policy) addPurpose(line string, number int) error {
	words := strings.Split(line, " ")
	if len(words) != 6 || words[0] != "purpose" {
		return badPolicy(number, "a purpose line is: purpose NAME write=SUITE read=SUITES signed=yes|no min-version=N")
	}
	r := Purpose{Name: words[1]}
	if !rules.ValidPurpose(r.Name) {
		return badPolicy(number, "the purpose name is not valid")
	}
	if _, err := p.Find(r.Name); err == nil {
		return badPolicy(number, "this purpose is in the policy twice")
	}
	if len(p.purposes) == maxPurposes {
		return badPolicy(number, "the policy has more than 256 purposes")
	}
	write, ok := strings.CutPrefix(words[2], "write=")
	if ok {
		r.Write, ok = suites.ByName(write)
	}
	if !ok {
		return badPolicy(number, "write= must name one suite")
	}
	read, ok := strings.CutPrefix(words[3], "read=")
	if ok {
		r.Read, ok = parseSuites(read)
	}
	if !ok {
		return badPolicy(number, "read= must list suites once each, in the order of their numbers")
	}
	if !slices.Contains(r.Read, r.Write) {
		return badPolicy(number, "the suite in write= must also be in read=")
	}
	switch words[4] {
	case "signed=yes":
		r.Signed = true
	case "signed=no":
	default:
		return badPolicy(number, "signed= must be yes or no")
	}
	least, ok := strings.CutPrefix(words[5], "min-version=")
	if ok {
		r.MinVersion, ok = parseNumber(least)
	}
	if !ok || r.MinVersion > p.Version {
		return badPolicy(number, "min-version= must be a number from 1 to the version of the policy")
	}
	p.purposes = append(p.purposes, r)
	return nil
}

func parseSuites(list string) ([]suites.Suite, bool) {
	var out []suites.Suite
	for name := range strings.SplitSeq(list, ",") {
		s, ok := suites.ByName(name)
		if !ok || len(out) > 0 && out[len(out)-1].Number() >= s.Number() {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// parseNumber is stricter than strconv, which allows a sign and leading zeros.
func parseNumber(s string) (uint64, bool) {
	if s == "" || s[0] < '1' || s[0] > '9' {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil && rules.ValidNumber(n)
}

func badPolicy(line int, message string) error {
	if line == 0 {
		return rules.Errorf(rules.BadPolicy, "The policy cannot be used: %s.", message)
	}
	return rules.Errorf(rules.BadPolicy, "The policy cannot be used, line %d: %s.", line, message)
}
