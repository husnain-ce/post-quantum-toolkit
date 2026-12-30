// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"crypto/sha256"
	"fmt"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/keys"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

// unsigned is a correct file for alice with one byte in it.
func (c *collector) unsigned(s suites.Suite) recipe {
	return recipe{
		suite: s, policyID: c.policyID, policyVersion: policyVersion, time: now,
		purpose: purposeFor(s, false), recipients: []*keys.Public{c.key(s, "alice").Public},
		plaintext: []byte("a"),
	}
}

func (c *collector) signed(s suites.Suite) recipe {
	r := c.unsigned(s)
	signer := c.key(s, "signer")
	r.purpose, r.signedByte = purposeFor(s, true), 1
	r.signerID = signer.Public.ID[:]
	r.sign = func(body []byte) []byte { return signature{}.sign(signer, body) }
	return r
}

func (c *collector) people(s suites.Suite, names ...string) []*keys.Public {
	var out []*keys.Public
	for _, n := range names {
		out = append(out, c.key(s, n).Public)
	}
	return out
}

func (c *collector) add(id string, r recipe, options ...option) {
	c.addFile(id, r, r.build().file, options...)
}

func (c *collector) addFile(id string, r recipe, file []byte, options ...option) {
	k := openCase{
		ID: fmt.Sprintf("s%d-%s", r.suite.Number(), id), File: file,
		Key: name(r.suite, "alice"), Policy: "main", Purpose: r.purpose,
		Signers: []string{}, Now: now, Result: "ok",
	}
	if r.signedByte == 1 {
		k.Signers = append(k.Signers, name(r.suite, "signer")+"-pub")
	}
	for _, o := range options {
		o(&k)
	}
	if k.Result == "ok" {
		n := len(r.plaintext)
		k.PlaintextLength = &n
		k.PlaintextSHA256 = fmt.Sprintf("%x", sha256.Sum256(r.plaintext))
	}
	c.cases = append(c.cases, k)
}

func (c *collector) keyFiles() {
	s := suites.All()[0]
	plain := c.unsigned(s)
	file := plain.build().file
	c.addFile("crlf-key-comment", plain, file, forKey("s1-alice-crlf"))
	c.addFile("cr-in-key-comment", plain, file, forKey("s1-alice-cr"), result("bad-key"))

	signed := c.signed(s)
	c.add("trusted-key-twice", signed, signers("s1-signer-pub", "s1-signer-pub"))

	// Use the ID of the trusted nonpoint key before signing. Leaving the
	// original ID here would stop at the trust check instead.
	id := publicID(pubVer, s, c.nonpointKey())
	signed.signerID = id[:]
	c.add("ed25519-not-a-point", signed, signers("s1-nonpoint-pub"), result("failed"))
}
