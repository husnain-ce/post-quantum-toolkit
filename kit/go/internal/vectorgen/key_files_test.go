// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

// A bad key file must be the only difference from the successful call.
// Otherwise the case might pass for the wrong reason.
func TestKeyFileCases(t *testing.T) {
	w := newWorld()
	keys := keyCases(w)
	files := openCases(w)
	find := func(id string) openCase {
		t.Helper()
		for _, c := range files {
			if c.ID == id {
				return c
			}
		}
		t.Fatalf("missing %s", id)
		return openCase{}
	}
	checkKey := func(name string, valid bool) {
		t.Helper()
		if w.texts[name] == "" || !slices.ContainsFunc(keys, func(k keyCase) bool {
			return k.Text == w.texts[name] && k.Valid == valid
		}) {
			t.Fatalf("missing matching key case for %s", name)
		}
	}

	bad, good := find("s1-cr-in-key-comment"), find("s1-crlf-key-comment")
	checkKey(bad.Key, false)
	checkKey(good.Key, true)
	if bad.Result != "bad-key" || good.Result != "ok" || !bytes.Equal(bad.File, good.File) ||
		strings.Replace(w.texts[bad.Key], "\r", "", 1) != w.texts[good.Key] {
		t.Fatal("the two calls should differ only by a CR inside the comment")
	}

	twice := find("s1-trusted-key-twice")
	if twice.Result != "ok" || !slices.Equal(twice.Signers, []string{"s1-signer-pub", "s1-signer-pub"}) {
		t.Fatal("expected two references to the signing key")
	}

	c := find("s1-ed25519-not-a-point")
	if c.Result != "failed" || len(c.Signers) != 1 {
		t.Fatal("the signature check should fail with one trusted key")
	}
	checkKey(c.Signers[0], true)
	// The actual signer must still verify both halves over the changed ID.
	s := suites.All()[0]
	at := len(c.File) - s.Sizes().Signature
	if err := s.Verify(w.key(s, "signer").Public.Bytes, c.File[:at], c.File[at:]); err != nil {
		t.Fatal("the underlying signature is broken")
	}
}
