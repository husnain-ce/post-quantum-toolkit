// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"crypto/ed25519"
	"fmt"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/keys"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

const now = 1_800_000_000

// The policy that most cases use. Its version leaves room below and above.
const (
	policyVersion = 7
	minVersion    = 3
)

const longPurpose = "a23456789.123456789_123456789-123456789.123456789_123456789-123"

// world holds the named keys and policies that the cases share.
type world struct {
	secret   map[string]*keys.Secret
	texts    map[string]string
	policies map[string]string
	policyID [32]byte
	otherID  [32]byte
}

func newWorld() *world {
	w := &world{
		secret: map[string]*keys.Secret{}, texts: map[string]string{}, policies: map[string]string{},
		policyID: [32]byte(suites.Random(32)), otherID: [32]byte(suites.Random(32)),
	}
	for _, s := range suites.All() {
		for _, name := range []string{"alice", "bob", "carol"} {
			w.add(s, name, suites.Encryption)
		}
		for _, name := range []string{"signer", "other-signer"} {
			w.add(s, name, suites.Signing)
		}
	}
	w.texts["s1-alice-crlf"] = "# reader\r\n" + w.texts["s1-alice"]
	w.texts["s1-alice-cr"] = "# rea\rder\r\n" + w.texts["s1-alice"]
	w.texts["s1-nonpoint-pub"] = text(pubVer, suites.All()[0].Name(), w.nonpointKey())
	w.policies["main"] = w.mainPolicy()
	w.policies["largest-version"] = fmt.Sprintf(
		"hfc0 policy\nid %x\nversion 9007199254740991\npurpose archive write=hybrid-x25519 read=hybrid-x25519 signed=no min-version=9007199254740991\n", w.policyID)
	return w
}

// The encoding of y = 2 is not a point on Ed25519. Keep the signer's
// ML-DSA half so that only the Ed25519 verification fails.
func (w *world) nonpointKey() []byte {
	key := w.secret["s1-signer"].Public.Bytes
	var point [ed25519.PublicKeySize]byte
	point[0] = 2
	return join(key[:len(key)-len(point)], point[:])
}

// name gives a key its name in the vectors, such as "s1-alice".
func name(s suites.Suite, person string) string { return fmt.Sprintf("s%d-%s", s.Number(), person) }

func (w *world) add(s suites.Suite, person string, use suites.Use) {
	k := must(keys.Generate(s, use))
	n := name(s, person)
	w.secret[n] = k
	w.texts[n] = k.Text()
	w.texts[n+"-pub"] = k.Public.Text()
}

func (w *world) key(s suites.Suite, person string) *keys.Secret { return w.secret[name(s, person)] }

func (w *world) mainPolicy() string {
	var b strings.Builder
	fmt.Fprintf(&b, "hfc0 policy\nid %x\nversion %d\n# one signed and one unsigned purpose for each suite\n", w.policyID, policyVersion)
	for _, s := range suites.All() {
		for _, signed := range []string{"yes", "no"} {
			fmt.Fprintf(&b, "purpose %s write=%s read=%s signed=%s min-version=%d\n",
				purposeFor(s, signed == "yes"), s.Name(), s.Name(), signed, minVersion)
		}
	}
	all := "hybrid-x25519,hybrid-p384,pure-1024"
	fmt.Fprintf(&b, "purpose any write=hybrid-x25519 read=%s signed=no min-version=1\n", all)
	fmt.Fprintf(&b, "purpose %s write=hybrid-x25519 read=%s signed=no min-version=1\n", longPurpose, all)
	return b.String()
}

func purposeFor(s suites.Suite, signed bool) string {
	if signed {
		return fmt.Sprintf("signed.%d", s.Number())
	}
	return fmt.Sprintf("plain.%d", s.Number())
}
