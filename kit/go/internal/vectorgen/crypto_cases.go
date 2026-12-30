// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"cmp"
	"crypto/sha512"
	"maps"
	"math/big"
	"slices"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

func sortCases(cases []openCase) {
	slices.SortFunc(cases, func(a, b openCase) int { return cmp.Compare(a.ID, b.ID) })
}

// keysAndTags covers step 6 up to the header tag.
func (c *collector) keysAndTags() {
	failed := result("failed")
	for _, s := range suites.All() {
		sizes := s.Sizes()
		change := func(id string, edit func(*recipe)) {
			r := c.unsigned(s)
			edit(&r)
			c.add(id, r, failed)
		}
		onEntry := func(edit func(*entry)) func(*recipe) {
			return func(r *recipe) {
				r.entries = func(e []entry) []entry { edit(&e[0]); return e }
			}
		}
		change("enc-first-byte-changed", onEntry(func(e *entry) { e.enc = flip(e.enc, 0) }))
		change("enc-last-byte-changed", onEntry(func(e *entry) { e.enc = flipLast(e.enc) }))
		change("wrapped-key-changed", onEntry(func(e *entry) { e.wrapped = flip(e.wrapped, 0) }))
		change("wrapped-key-of-another-file", onEntry(func(e *entry) { e.wrapped = suites.Random(48) }))
		change("wrapped-for-another-id", func(r *recipe) {
			bob := c.key(s, "bob").Public.ID
			r.info = func(suite, _ []byte) []byte { return join([]byte(v+" recipient"), suite, bob[:]) }
		})
		change("wrapped-with-empty-info", func(r *recipe) {
			r.info = func(_, _ []byte) []byte { return nil }
		})
		change("wrapped-with-suite-of-another", func(r *recipe) {
			r.info = func(_, id []byte) []byte { return join([]byte(v+" recipient"), u16(9), id) }
		})
		change("tag-first-byte-changed", func(r *recipe) { r.tag = func(t []byte) []byte { return flip(t, 0) } })
		change("tag-last-byte-changed", func(r *recipe) { r.tag = flipLast })
		change("tag-cut-to-16-and-filled", func(r *recipe) {
			r.tag = func(t []byte) []byte { return join(t[:16], make([]byte, sizes.Tag-16)) }
		})

		// These change the header of a finished file, so the tag no longer fits.
		r := c.unsigned(s)
		r.recipients = c.people(s, "alice", "bob")
		b := r.build()
		size := 32 + sizes.Encapsulation + 48
		at := len(b.header) - size
		if bytes.Equal(b.entries[1].id, r.recipients[0].ID[:]) {
			at -= size
		}
		c.addFile("other-recipient-changed", r, flip(b.file, at+size-1), failed)
		c.addFile("time-changed-in-finished-file", r, flip(b.file, 6+32+8+7), failed)
		c.addFile("version-changed-in-finished-file", r, flip(b.file, 6+32+7), failed)

		// The tag is right for the new header, but the records belong to the old
		// tag. A recipient knows the file key and can make such a file.
		moved := c.unsigned(s)
		first := moved.build()
		moved.time--
		second := rebuildTag(moved, first)
		c.addFile("records-under-a-new-tag", moved, second, failed)
	}

	// In these, every other value fits the share as it is sent. Only the rules on
	// the share itself can refuse the file.
	s := suites.All()[0]
	c.add("x25519-secret-all-zero", c.withShare(s, zeroShare), failed)
	c.add("enc-x25519-high-bit", c.withShare(s, highBitShare), failed)
	c.add("enc-x25519-9-plus-p", c.withShare(s, unreducedShare), failed)

	s = suites.All()[1]
	c.add("enc-point-prefix-06-or-07", c.withShare(s, hybridPointShare), failed)
	for id, point := range map[string][]byte{
		"enc-point-off-the-curve": join([]byte{4}, make([]byte, 95), []byte{1}),
		"enc-point-all-zero":      make([]byte, 97),
	} {
		r := c.unsigned(s)
		r.entries = func(e []entry) []entry {
			e[0].enc = join(e[0].enc[:1568], point)
			return e
		}
		c.add(id, r, failed)
	}
	sortCases(c.cases[len(c.cases)-2:])
}

// rebuildTag gives the recipe's header a correct tag with the file key of old,
// and keeps the records of old.
func rebuildTag(r recipe, old built) []byte {
	r.entries = func([]entry) []entry { return old.entries }
	header := r.headerBytes(old.entries)
	tag := tagFor(r.suite, old.headerKey, header)
	records := old.body[len(old.header)+len(old.tag):]
	return join(header, tag, records)
}

func (c *collector) recordRules() {
	failed := result("failed")
	for _, s := range suites.All() {
		change := func(id string, edit func(*recipe)) {
			r := c.unsigned(s)
			edit(&r)
			c.add(id, r, failed)
		}
		change("only-record-not-final", func(r *recipe) { r.flag = func(int, bool) bool { return false } })
		change("only-record-at-index-1", func(r *recipe) { r.index = func(int) int { return 1 } })
		change("record-changed", func(r *recipe) {
			r.records = func(p [][]byte) [][]byte { return [][]byte{flip(p[0], 12)} }
		})
		change("record-nonce-changed", func(r *recipe) {
			r.records = func(p [][]byte) [][]byte { return [][]byte{flip(p[0], 0)} }
		})
		change("record-repeated", func(r *recipe) {
			r.records = func(p [][]byte) [][]byte { return [][]byte{p[0], p[0]} }
		})
		change("first-record-dropped", func(r *recipe) {
			r.plaintext = suites.Random(pieceSize + 1)
			r.records = func(p [][]byte) [][]byte { return p[1:] }
		})
	}

	s := suites.All()[0]
	long := func(id string, size int, kind string, edit func(*recipe)) {
		r := c.unsigned(s)
		r.plaintext = suites.Random(size)
		edit(&r)
		c.add(id, r, result(kind))
	}
	long("records-swapped", 2*pieceSize, "failed", func(r *recipe) {
		r.records = func(p [][]byte) [][]byte { return [][]byte{p[1], p[0]} }
	})
	long("last-record-dropped", pieceSize+1, "failed", func(r *recipe) {
		r.records = func(p [][]byte) [][]byte { return p[:1] }
	})
	long("both-records-final", pieceSize+1, "failed", func(r *recipe) {
		r.flag = func(int, bool) bool { return true }
	})
	// The empty record is encrypted correctly, so only the rule on its length
	// can stop the file.
	long("empty-last-record", pieceSize, "bad-file", func(r *recipe) {
		r.flag = func(int, bool) bool { return false }
		r.extraEmpty = true
	})
	long("last-record-too-short", pieceSize, "bad-file", func(r *recipe) {
		r.records = func(p [][]byte) [][]byte { return [][]byte{p[0], make([]byte, 27)} }
	})
}

func (c *collector) signatures() {
	failed, no := result("failed"), result("not-allowed")
	for _, s := range suites.All() {
		signer, other := c.key(s, "signer"), c.key(s, "other-signer")
		otherName := name(s, "other-signer") + "-pub"
		good := c.signed(s)
		file := good.build().file
		unsignedLen := len(file) - s.Sizes().Signature
		neighbour := suites.All()[s.Number()%3]

		c.addFile("no-trusted-signer", good, file, no, signers())
		c.addFile("signer-not-trusted", good, file, no, signers(otherName))
		c.addFile("trusted-signer-of-another-suite", good, file, no, signers(name(neighbour, "signer")+"-pub"))
		c.addFile("signature-first-byte-changed", good, flip(file, unsignedLen), failed)
		c.addFile("signature-last-byte-changed", good, flipLast(file), failed)
		c.addFile("signed-record-changed", good, flip(file, unsignedLen-1), failed)
		c.addFile("signed-time-changed", good, flip(file, 6+32+8+7), failed)

		sign := func(id string, how func(body []byte) []byte) {
			r := good
			r.sign = how
			c.add(id, r, failed)
		}
		empty, wrong := "", v+" other"
		sign("signature-with-empty-ml-dsa-context", func(b []byte) []byte {
			return signature{mldsaContext: &empty}.sign(signer, b)
		})
		sign("signature-with-wrong-ml-dsa-context", func(b []byte) []byte {
			return signature{mldsaContext: &wrong}.sign(signer, b)
		})
		sign("signature-with-wrong-file-context", func(b []byte) []byte {
			return signature{fileContext: &wrong}.sign(signer, b)
		})
		sign("signature-by-another-key", func(b []byte) []byte { return signature{}.sign(other, b) })
		sign("signature-all-zero", func([]byte) []byte { return make([]byte, s.Sizes().Signature) })
		sign("signature-without-last-body-byte", func(b []byte) []byte {
			return signature{}.sign(signer, b[:len(b)-1])
		})

		claimed := good
		claimed.signerID = other.Public.ID[:]
		c.add("signer-id-of-another-trusted-key", claimed, failed, signers(name(s, "signer")+"-pub", otherName))

		c.stripped(s)
		if s.Number() != 3 {
			c.halves(s, sign)
		}
	}
	c.p384Numbers()
}

// stripped takes the signature off a signed file and says "not signed" in the
// header. The tag cannot follow without the file key.
func (c *collector) stripped(s suites.Suite) {
	cut := func(p string) (recipe, []byte) {
		r := c.signed(s)
		r.purpose = p
		b := r.build()
		at := 6 + 32 + 8 + 8 + 1 + len(p)
		rest := b.body[at+1+32:]
		return r, join(b.body[:at], []byte{0}, rest)
	}
	r, file := cut(purposeFor(s, true))
	c.addFile("signature-removed-and-flag-cleared", r, file, result("not-allowed"))
	r, file = cut(purposeFor(s, false))
	c.addFile("signature-removed-under-signed-no", r, file, result("failed"), signers())
}

// halves breaks one half of a composite signature and leaves the other valid.
func (c *collector) halves(s suites.Suite, sign func(string, func([]byte) []byte)) {
	signer, other := c.key(s, "signer"), c.key(s, "other-signer")
	first := map[uint16]int{1: 3309, 2: 4627}[s.Number()]
	sign("signature-halves-swapped", func(b []byte) []byte {
		g := signature{}.sign(signer, b)
		return join(g[first:], g[:first])
	})
	sign("signature-ml-dsa-half-by-another-key", func(b []byte) []byte {
		return join(signature{}.sign(other, b)[:first], signature{}.sign(signer, b)[first:])
	})
	sign("signature-classic-half-by-another-key", func(b []byte) []byte {
		return join(signature{}.sign(signer, b)[:first], signature{}.sign(other, b)[first:])
	})
	sign("signature-ml-dsa-half-zero", func(b []byte) []byte {
		return join(make([]byte, first), signature{}.sign(signer, b)[first:])
	})
	sign("signature-classic-half-zero", func(b []byte) []byte {
		return join(signature{}.sign(signer, b)[:first], make([]byte, s.Sizes().Signature-first))
	})
}

// p384Numbers covers the rules on r and s in suite 2.
func (c *collector) p384Numbers() {
	s := suites.All()[1]
	signer := c.key(s, "signer")
	change := func(id string, edit func(r, s *big.Int) (*big.Int, *big.Int)) {
		file := c.signed(s)
		file.sign = func(body []byte) []byte {
			g := signature{}.sign(signer, body)
			at := len(g) - 96
			r, s := edit(new(big.Int).SetBytes(g[at:at+48]), new(big.Int).SetBytes(g[at+48:]))
			return join(g[:at], number(r), number(s))
		}
		c.add(id, file, result("failed"))
	}
	change("ecdsa-high-s", func(r, s *big.Int) (*big.Int, *big.Int) { return r, new(big.Int).Sub(order(), s) })
	change("ecdsa-r-0", func(_, s *big.Int) (*big.Int, *big.Int) { return new(big.Int), s })
	change("ecdsa-s-0", func(r, _ *big.Int) (*big.Int, *big.Int) { return r, new(big.Int) })
	change("ecdsa-r-is-n", func(_, s *big.Int) (*big.Int, *big.Int) { return order(), s })
	change("ecdsa-s-is-n", func(r, _ *big.Int) (*big.Int, *big.Int) { return r, order() })
	change("ecdsa-r-and-s-swapped", func(r, s *big.Int) (*big.Int, *big.Int) { return s, r })

	file := c.signed(s)
	file.sign = func(body []byte) []byte {
		return signature{ecdsaHash: func(m []byte) []byte { h := sha512.Sum512(m); return h[:] }}.sign(signer, body)
	}
	c.add("ecdsa-with-sha-512", file, result("failed"))
}
