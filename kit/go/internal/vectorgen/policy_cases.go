// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"fmt"
	"strings"
)

func policyCases() []policyCase {
	const (
		id   = "id 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n"
		head = "hfc0 policy\n" + id + "version 3\n"
		line = "purpose archive write=hybrid-x25519 read=hybrid-x25519,hybrid-p384 signed=yes min-version=1\n"
	)
	var out []policyCase
	add := func(id, text string, valid bool) { out = append(out, policyCase{id, text, valid}) }
	good := func(id, text string) { add(id, text, true) }
	bad := func(id, text string) { add(id, text, false) }
	// swap changes one thing in the policy of the specification.
	swap := func(old, with string) string {
		if !strings.Contains(head+line, old) {
			panic("the policy does not contain " + old)
		}
		return strings.Replace(head+line, old, with, 1)
	}
	purposes := func(n int) string {
		var b strings.Builder
		b.WriteString(head)
		for i := range n {
			fmt.Fprintf(&b, "purpose p%d write=pure-1024 read=pure-1024 signed=no min-version=1\n", i)
		}
		return b.String()
	}

	good("as-in-the-specification", head+line)
	good("last-lf-missing", strings.TrimSuffix(head+line, "\n"))
	good("comments-and-empty-lines", "# first\n\n"+strings.ReplaceAll(head+line, "\n", "\n# é between\n\n"))
	good("all-suites", swap("read=hybrid-x25519,hybrid-p384", "read=hybrid-x25519,hybrid-p384,pure-1024"))
	good("read-one-suite", swap("read=hybrid-x25519,hybrid-p384", "read=hybrid-x25519"))
	good("write-second-suite", swap("write=hybrid-x25519", "write=hybrid-p384"))
	good("signed-no", swap("signed=yes", "signed=no"))
	good("min-version-is-version", swap("min-version=1", "min-version=3"))
	good("largest-version", swap("version 3", "version 9007199254740991"))
	good("purpose-one-character", swap("archive", "7"))
	good("purpose-with-punctuation", swap("archive", "a.b_c-d-"))
	good("purpose-63-long", swap("archive", longPurpose))
	good("purposes-that-share-a-prefix", head+line+strings.Replace(line, "archive", "archive2", 1))
	good("256-purposes", purposes(256))
	bad("257-purposes", purposes(257))
	comment := "#" + strings.Repeat("x", 65536-len(head+line)-2) + "\n"
	good("65536-bytes", comment+head+line)
	bad("65537-bytes", "#"+comment+head+line)

	bad("empty", "")
	bad("only-comments", "# nothing\n")
	bad("cr-lf", strings.ReplaceAll(head+line, "\n", "\r\n"))
	bad("cr-in-a-comment", "# a\r\n"+head+line)
	bad("cr-at-the-end", head+line+"\r")
	bad("byte-order-mark", "\ufeff"+head+line)
	bad("no-purpose", head)
	bad("first-line-missing", strings.TrimPrefix(head+line, "hfc0 policy\n"))
	bad("first-line-of-another-format", swap("hfc0 policy", "hfc1 policy"))
	bad("first-line-uppercase", swap("hfc0 policy", "HFC0 policy"))
	bad("space-before-first-line", " "+head+line)
	bad("space-after-first-line", swap("policy\n", "policy \n"))
	bad("line-with-only-a-space", head+" \n"+line)
	bad("comment-after-a-space", head+" # no\n"+line)
	bad("comment-behind-a-line", swap("version 3\n", "version 3 # no\n"))
	bad("id-missing", swap(id, ""))
	bad("id-after-version", "hfc0 policy\nversion 3\n"+id+line)
	bad("id-repeated", swap(id, id+id))
	bad("id-uppercase", swap("aabbccddeeff\n", "AABBCCDDEEFF\n"))
	bad("id-62-digits", swap("ddeeff\n", "ddee\n"))
	bad("id-66-digits", swap("ddeeff\n", "ddeeffff\n"))
	bad("id-not-hex", swap("ddeeff\n", "ddeefg\n"))
	bad("id-two-spaces", swap("id 0", "id  0"))
	bad("version-missing", swap("version 3\n", ""))
	bad("version-repeated", swap("version 3\n", "version 3\nversion 3\n"))
	bad("version-after-purpose", "hfc0 policy\n"+id+line+"version 3\n")
	for _, n := range []struct{ id, text string }{
		{"0", "0"}, {"empty", ""}, {"leading-zero", "03"}, {"plus", "+3"}, {"minus", "-3"},
		{"2^53", "9007199254740992"}, {"2^64-plus-3", "18446744073709551619"}, {"hex", "0x3"},
		{"exponent", "3e0"}, {"fraction", "3.0"}, {"underscore", "1_0"}, {"other-digits", "٣"},
	} {
		bad("version-"+n.id, swap("version 3", "version "+n.text))
		bad("min-version-"+n.id, swap("min-version=1", "min-version="+n.text))
	}
	bad("min-version-above-version", swap("min-version=1", "min-version=4"))
	bad("purpose-repeated", head+line+line)
	bad("purpose-empty", swap("archive", ""))
	bad("purpose-uppercase", swap("archive", "Archive"))
	bad("purpose-starts-with-dash", swap("archive", "-archive"))
	bad("purpose-starts-with-dot", swap("archive", ".archive"))
	bad("purpose-starts-with-underscore", swap("archive", "_archive"))
	bad("purpose-with-slash", swap("archive", "a/b"))
	bad("purpose-not-ascii", swap("archive", "archivé"))
	bad("purpose-64-long", swap("archive", longPurpose+"4"))
	bad("two-spaces", swap("archive write", "archive  write"))
	bad("tab", swap("archive write", "archive\twrite"))
	bad("space-at-the-end", swap("min-version=1\n", "min-version=1 \n"))
	bad("space-at-the-start", swap("purpose archive", " purpose archive"))
	bad("write-missing", swap("write=hybrid-x25519 ", ""))
	bad("read-missing", swap("read=hybrid-x25519,hybrid-p384 ", ""))
	bad("signed-missing", swap("signed=yes ", ""))
	bad("min-version-missing", swap(" min-version=1", ""))
	bad("fields-in-another-order", swap("signed=yes min-version=1", "min-version=1 signed=yes"))
	bad("unknown-field", swap("min-version=1", "min-version=1 note=x"))
	bad("write-unknown-suite", swap("write=hybrid-x25519", "write=aes"))
	bad("write-two-suites", swap("write=hybrid-x25519", "write=hybrid-x25519,hybrid-p384"))
	bad("write-suite-number", swap("write=hybrid-x25519", "write=1"))
	bad("write-not-in-read", swap("write=hybrid-x25519", "write=pure-1024"))
	bad("read-empty", swap("read=hybrid-x25519,hybrid-p384", "read="))
	bad("read-unknown-suite", swap("hybrid-p384", "rsa"))
	bad("read-wrong-order", swap("hybrid-x25519,hybrid-p384", "hybrid-p384,hybrid-x25519"))
	bad("read-repeated", swap("hybrid-x25519,hybrid-p384", "hybrid-x25519,hybrid-x25519"))
	bad("read-comma-at-the-end", swap("hybrid-p384 ", "hybrid-p384, "))
	bad("read-space-after-comma", swap(",hybrid-p384", ", hybrid-p384"))
	bad("signed-true", swap("signed=yes", "signed=true"))
	bad("signed-uppercase", swap("signed=yes", "signed=YES"))
	bad("signed-empty", swap("signed=yes", "signed="))
	return out
}
