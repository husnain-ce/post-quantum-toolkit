// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"fmt"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/keys"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

// collector gathers open cases. Each case starts from one that is right for its
// recipe, and an option changes the call or the expected result.
type collector struct {
	*world
	cases []openCase
}

type option func(*openCase)

func forKey(name string) option { return func(c *openCase) { c.Key = name } }

func result(kind string) option { return func(c *openCase) { c.Result = kind } }
func maximum(n int64) option    { return func(c *openCase) { c.MaxPlaintext = n } }
func purpose(p string) option   { return func(c *openCase) { c.Purpose = p } }
func signers(names ...string) option {
	return func(c *openCase) { c.Signers = append([]string{}, names...) }
}

func openCases(w *world) []openCase {
	c := &collector{world: w}
	c.goodFiles()
	c.keyFiles()
	c.structure()
	c.lengths()
	c.policyRules()
	c.order()
	c.keysAndTags()
	c.recordRules()
	c.signatures()
	return c.cases
}

func (c *collector) goodFiles() {
	for _, s := range suites.All() {
		// The large files fill most of the vectors, so suites 2 and 3 have one
		// each. Cutting into records does not depend on the suite.
		plainSizes, signedSizes := []int{0, 1, 65536, 65537}, []int{0, 1, 65536, 65537}
		switch s.Number() {
		case 2:
			plainSizes, signedSizes = []int{0, 1}, []int{0, 1, 65537}
		case 3:
			plainSizes, signedSizes = []int{0, 1, 65536}, []int{0, 1}
		}
		for _, size := range plainSizes {
			r := c.unsigned(s)
			r.plaintext = suites.Random(size)
			c.add(fmt.Sprintf("unsigned-%d", size), r)
		}
		for _, size := range signedSizes {
			r := c.signed(s)
			r.plaintext = suites.Random(size)
			c.add(fmt.Sprintf("signed-%d", size), r)
		}
		two := c.unsigned(s)
		two.recipients = c.people(s, "alice", "bob")
		file := two.build().file
		c.addFile("two-recipients-first", two, file)
		c.addFile("two-recipients-second", two, file, forKey(name(s, "bob")))
		c.addFile("two-recipients-neither", two, file, result("no-key"),
			forKey(name(s, "carol")))

		three := c.signed(s)
		three.recipients = c.people(s, "alice", "bob", "carol")
		c.add("signed-three-recipients", three, signers(name(s, "other-signer")+"-pub", name(s, "signer")+"-pub"))

		c.add("hpke-from-appendix-a", c.withShare(s, exchange))

		// A reader cannot check the entry of another recipient.
		broken := two
		broken.entries = func(e []entry) []entry {
			bob := c.key(s, "bob").Public.ID
			for i := range e {
				if bytes.Equal(e[i].id, bob[:]) {
					e[i].enc, e[i].wrapped = make([]byte, len(e[i].enc)), make([]byte, len(e[i].wrapped))
				}
			}
			return e
		}
		c.add("entry-of-another-recipient-broken", broken)

		other := suites.All()[s.Number()%3]
		c.add("key-of-another-suite", c.unsigned(s), result("no-key"),
			forKey(name(other, "alice")))
	}
	s := suites.All()[0]
	many := c.unsigned(s)
	many.recipients = append(many.recipients, c.strangers(s, 63)...)
	c.add("64-recipients", many)
	many.recipients = append(many.recipients, c.strangers(s, 1)...)
	c.add("65-recipients", many, result("bad-file"))
}

// withShare is a file whose entry was made by hand with this classical half.
func (c *collector) withShare(s suites.Suite, share shareFunc) recipe {
	r := c.unsigned(s)
	r.wrap = func(k *keys.Public, info, fileKey []byte) ([]byte, []byte) {
		return wrapByHand(k, info, fileKey, share)
	}
	return r
}

func (c *collector) strangers(s suites.Suite, n int) []*keys.Public {
	var out []*keys.Public
	for range n {
		out = append(out, must(keys.Generate(s, suites.Encryption)).Public)
	}
	return out
}

// lengths checks the size limit and files that end in the wrong place.
func (c *collector) lengths() {
	s := suites.All()[0]
	r := c.unsigned(s)
	r.plaintext = suites.Random(1000)
	file := r.build().file
	c.addFile("limit-exact", r, file, maximum(1000))
	c.addFile("limit-one-over", r, file, maximum(999), result("too-large"))
	r.plaintext = suites.Random(100_000)
	// The file is short enough for the limit on files. Its plaintext is not.
	c.add("limit-within-headroom", r, maximum(1), result("too-large"))

	c.addFile("garbage-over-the-file-limit", c.unsigned(s), make([]byte, 1+28+131072+1), maximum(1), result("too-large"))

	for _, s := range suites.All() {
		plain, signed := c.unsigned(s), c.signed(s)
		plainFile, signedFile := plain.build().file, signed.build().file
		header := len(plainFile) - s.Sizes().Tag - 29
		cuts := map[string]int{
			"cut-to-nothing": 0, "cut-in-magic": 2, "cut-in-policy-id": 20, "cut-in-purpose": 57,
			"cut-in-recipient": header - 100, "cut-after-header": header, "cut-in-tag": header + 5,
			"cut-after-tag": header + s.Sizes().Tag, "cut-in-nonce": header + s.Sizes().Tag + 27,
		}
		for _, id := range sortedKeys(cuts) {
			c.addFile(id, plain, plainFile[:cuts[id]], result("bad-file"))
		}
		c.addFile("cut-last-byte", plain, plainFile[:len(plainFile)-1], result("failed"))
		c.addFile("byte-added", plain, join(plainFile, []byte{0}), result("failed"))
		c.addFile("signed-cut-last-byte", signed, signedFile[:len(signedFile)-1], result("failed"))
		c.addFile("signed-byte-added", signed, join(signedFile, []byte{0}), result("failed"))
		// Everything else in these two is right, so only the rule itself can refuse them.
		badFlag := bytes.Clone(signedFile)
		badFlag[bytes.Index(badFlag, signed.signerID)-1] = 2
		c.addFile("signed-complete-byte-2", signed, badFlag, result("bad-file"))
		c.addFile("signed-shorter-than-signature", signed, signedFile[:len(signedFile)-s.Sizes().Signature+29], result("bad-file"))
		c.addFile("signature-cut-off", signed, signedFile[:len(signedFile)-s.Sizes().Signature], result("bad-file"))
	}
}

// structure breaks one rule of section 7, step 2, in files that are otherwise
// consistent: the tag and the records belong to the header as it stands.
func (c *collector) structure() {
	bad := result("bad-file")
	for _, s := range suites.All() {
		number := byte(s.Number())
		starts := map[string][]byte{
			"wrong-magic":     {'H', 'F', 'D', 0, 0, number},
			"lowercase-magic": {'h', 'f', 'c', 0, 0, number},
			"version-1":       {'H', 'F', 'C', 1, 0, number},
			"suite-0":         {'H', 'F', 'C', 0, 0, 0},
			"suite-4":         {'H', 'F', 'C', 0, 0, 4},
			"suite-high-byte": {'H', 'F', 'C', 0, 1, number},
		}
		for _, id := range sortedKeys(starts) {
			r := c.unsigned(s)
			r.start = starts[id]
			c.add(id, r, bad)
		}
	}
	s := suites.All()[0]
	change := func(id string, edit func(*recipe), options ...option) {
		r := c.unsigned(s)
		edit(&r)
		c.add(id, r, append([]option{bad}, options...)...)
	}
	change("policy-version-0", func(r *recipe) { r.policyVersion = 0 })
	change("policy-version-2^53", func(r *recipe) { r.policyVersion = 1 << 53 })
	change("time-0", func(r *recipe) { r.time = 0 })
	change("time-2^53", func(r *recipe) { r.time = 1 << 53 })
	change("time-2^63", func(r *recipe) { r.time = 1 << 63 })
	for id, p := range map[string]string{
		"purpose-empty": "", "purpose-uppercase": "Archive", "purpose-starts-with-dash": "-archive",
		"purpose-starts-with-dot": ".archive", "purpose-with-space": "my archive", "purpose-with-newline": "archive\n",
		"purpose-not-ascii": "archivé", "purpose-64-long": longPurpose + "4", "purpose-with-nul": "archive\x00",
	} {
		change(id, func(r *recipe) { r.purpose = p }, purpose("any"))
	}
	sortCases(c.cases[len(c.cases)-9:])
	change("signed-byte-2", func(r *recipe) { r.signedByte = 2 })
	change("signed-byte-255", func(r *recipe) { r.signedByte = 255 })
	change("0-recipients", func(r *recipe) { r.recipients = nil })
	change("count-too-high", func(r *recipe) { r.count = func(n int) int { return n + 1 } })
	change("recipients-in-falling-order", func(r *recipe) {
		r.recipients = c.people(s, "alice", "bob")
		r.entries = func(e []entry) []entry { return []entry{e[1], e[0]} }
	})
	change("recipient-repeated", func(r *recipe) {
		r.entries = func(e []entry) []entry { return []entry{e[0], e[0]} }
	})
}

func (c *collector) policyRules() {
	s := suites.All()[0]
	no := result("not-allowed")
	change := func(id string, edit func(*recipe), options ...option) {
		r := c.unsigned(s)
		edit(&r)
		c.add(id, r, options...)
	}
	same := func(*recipe) {}
	change("purpose-not-in-policy", func(r *recipe) { r.purpose = "unknown" }, no)
	change("purpose-of-caller-not-in-policy", same, no, purpose("unknown"))
	change("purpose-of-another-kind", same, no, purpose("any"))
	change("purpose-63-long", func(r *recipe) { r.purpose = longPurpose })
	change("another-policy", func(r *recipe) { r.policyID = c.otherID }, no)
	change("policy-version-below-min", func(r *recipe) { r.policyVersion = minVersion - 1 }, no)
	change("policy-version-at-min", func(r *recipe) { r.policyVersion = minVersion })
	change("policy-version-above", func(r *recipe) { r.policyVersion = policyVersion + 1 }, no)
	change("policy-version-largest", func(r *recipe) { r.policyVersion = 1<<53 - 1; r.purpose = "archive" },
		func(k *openCase) { k.Policy = "largest-version" })
	change("time-300-ahead", func(r *recipe) { r.time = now + 300 })
	change("time-301-ahead", func(r *recipe) { r.time = now + 301 }, no)
	change("time-largest", func(r *recipe) { r.time = 1<<53 - 1 }, no)
	change("time-long-ago", func(r *recipe) { r.time = 1 })
	for i, s := range suites.All() {
		r := c.unsigned(s)
		r.purpose = "any"
		c.add("suite-in-read", r)
		r.purpose = purposeFor(suites.All()[(i+1)%3], false)
		c.add("suite-not-in-read", r, no)

		signed := c.signed(s)
		signed.purpose = purposeFor(s, false)
		c.add("signed-under-signed-no", signed, no, signers())
		// Nothing is wrong with the file. The call expects a check that this
		// purpose does not make.
		c.add("signers-under-signed-no", c.unsigned(s), result("bad-argument"), signers(name(s, "signer")+"-pub"))
		plain := c.unsigned(s)
		plain.purpose = purposeFor(s, true)
		c.add("unsigned-under-signed-yes", plain, no, signers(name(s, "signer")+"-pub"))
	}
}

// order has two faults in each file. The one that section 7 finds first wins.
func (c *collector) order() {
	s := suites.All()[0]
	r := c.unsigned(s)
	r.plaintext = suites.Random(10)
	c.add("order-limit-before-policy", r, maximum(9), purpose("unknown"), result("too-large"))
	c.add("order-signers-before-limit", r, maximum(9), signers(name(s, "signer")+"-pub"), result("bad-argument"))
	r.signedByte = 2
	c.add("order-structure-before-policy", r, purpose("unknown"), result("bad-file"))

	forged := c.signed(s)
	forged.file = flipLast
	c.add("order-policy-before-signature", forged, purpose("any"), signers(), result("not-allowed"))
	c.add("order-signature-before-recipient", forged, result("failed"),
		forKey(name(s, "bob")))
	c.add("order-signer-before-recipient", c.signed(s), signers(), result("not-allowed"),
		forKey(name(s, "bob")))
}

func flipLast(b []byte) []byte { return flip(b, len(b)-1) }

func flip(b []byte, at int) []byte {
	out := bytes.Clone(b)
	out[at] ^= 1
	return out
}
