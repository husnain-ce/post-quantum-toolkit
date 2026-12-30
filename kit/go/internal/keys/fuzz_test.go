// SPDX-License-Identifier: Apache-2.0 OR MIT

package keys

import (
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

// FuzzParse checks that a key that is accepted has exactly one spelling: the
// line in the file is what the library itself prints.
func FuzzParse(f *testing.F) {
	for _, s := range suites.All() {
		for _, use := range []suites.Use{suites.Encryption, suites.Signing} {
			k, err := Generate(s, use)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(k.Text())
			f.Add("# comment\r\n\n" + k.Public.Text() + "\n")
		}
	}
	f.Add("hfc0.secret-signing.pure-1024.AAAA")
	f.Fuzz(func(t *testing.T, text string) {
		for _, use := range []suites.Use{suites.Encryption, suites.Signing} {
			if k, err := ParseSecret(text, use); err == nil && !hasLine(text, k.Text()) {
				t.Error("a secret key has two spellings")
			}
			if k, err := ParsePublic(text, use); err == nil && !hasLine(text, k.Text()) {
				t.Error("a public key has two spellings")
			}
		}
	})
}

func hasLine(text, line string) bool {
	for l := range strings.SplitSeq(text, "\n") {
		if strings.TrimSuffix(l, "\r") == line {
			return true
		}
	}
	return false
}
