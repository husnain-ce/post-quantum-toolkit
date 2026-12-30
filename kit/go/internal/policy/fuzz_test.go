// SPDX-License-Identifier: Apache-2.0 OR MIT

package policy

import (
	"strings"
	"testing"
)

const example = `hfc0 policy
id 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
version 3
purpose archive write=hybrid-x25519 read=hybrid-x25519,hybrid-p384 signed=yes min-version=1
purpose mail write=pure-1024 read=pure-1024 signed=no min-version=3
`

// FuzzParse checks that an accepted policy, without its comments and empty
// lines, is exactly what the library prints. So it has only one reading.
func FuzzParse(f *testing.F) {
	f.Add(example)
	f.Add("# comment\n\n" + strings.TrimSuffix(example, "\n"))
	f.Add(strings.ReplaceAll(example, "\n", "\r\n"))
	f.Fuzz(func(t *testing.T, text string) {
		p, err := Parse(text)
		if err != nil {
			return
		}
		var kept strings.Builder
		for line := range strings.SplitSeq(text, "\n") {
			if line != "" && line[0] != '#' {
				kept.WriteString(line + "\n")
			}
		}
		if kept.String() != p.Text() {
			t.Errorf("read as\n%s\nfrom\n%s", p.Text(), kept.String())
		}
	})
}
