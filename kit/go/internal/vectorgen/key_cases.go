// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

const (
	pubEnc = "public-encryption"
	secDec = "secret-decryption"
	pubVer = "public-verification"
	secSig = "secret-signing"
)

// text writes a key with a correct check, whatever the bytes are.
func text(kind, suite string, key []byte) string {
	prefix := "hfc0." + kind + "." + suite + "."
	sum := sha256.Sum256(join([]byte(prefix), key))
	return prefix + base64.RawURLEncoding.EncodeToString(join(key, sum[:4]))
}

type keyCollector struct {
	*world
	cases []keyCase
}

func keyCases(w *world) []keyCase {
	c := &keyCollector{world: w}
	c.forms()
	c.spelling()
	c.lengths()
	c.publicChecks()
	c.p384Seeds()
	return c.cases
}

func (c *keyCollector) bad(id, text string) {
	c.cases = append(c.cases, keyCase{ID: id, Text: text})
}

func publicID(kind string, s suites.Suite, key []byte) [32]byte {
	word := " recipient"
	if kind == pubVer {
		word = " signer"
	}
	return sha256.Sum256(join([]byte(v+word), u16(int(s.Number())), key))
}

func (c *keyCollector) goodPublic(id, kind string, s suites.Suite, key []byte, text string) {
	sum := publicID(kind, s, key)
	c.cases = append(c.cases, keyCase{
		ID: id, Text: text, Valid: true, Kind: kind, Suite: s.Name(), KeyID: hex.EncodeToString(sum[:]),
	})
}

func (c *keyCollector) goodSecret(id, kind string, s suites.Suite, public []byte, secretText string) {
	publicKind := pubEnc
	if kind == secSig {
		publicKind = pubVer
	}
	c.goodPublic(id, publicKind, s, public, secretText)
	last := &c.cases[len(c.cases)-1]
	last.Kind, last.Public = kind, text(publicKind, s.Name(), public)
}

func (c *keyCollector) forms() {
	for _, s := range suites.All() {
		alice, signer := c.key(s, "alice"), c.key(s, "signer")
		id := fmt.Sprintf("s%d-", s.Number())
		c.goodPublic(id+pubEnc, pubEnc, s, alice.Public.Bytes, text(pubEnc, s.Name(), alice.Public.Bytes))
		c.goodPublic(id+pubVer, pubVer, s, signer.Public.Bytes, text(pubVer, s.Name(), signer.Public.Bytes))
		c.goodSecret(id+secDec, secDec, s, alice.Public.Bytes, text(secDec, s.Name(), alice.Seed()))
		c.goodSecret(id+secSig, secSig, s, signer.Public.Bytes, text(secSig, s.Name(), signer.Seed()))
	}
}

// spelling uses one short key, because these rules do not depend on the kind.
func (c *keyCollector) spelling() {
	s := suites.All()[0]
	key := c.key(s, "alice")
	seed, public := key.Seed(), key.Public.Bytes
	t := text(secDec, s.Name(), seed)
	data := t[strings.LastIndex(t, ".")+1:]
	start := strings.TrimSuffix(t, data)
	good := func(id, text string) { c.goodSecret("text-"+id, secDec, s, public, text) }
	bad := func(id, text string) { c.bad("text-"+id, text) }

	good("crlf-comment", c.texts["s1-alice-crlf"])
	bad("cr-in-comment", c.texts["s1-alice-cr"])
	good("lf-at-the-end", t+"\n")
	good("cr-lf-at-the-end", t+"\r\n")
	good("comments-and-empty-lines", "# alicé\n\n"+t+"\n\n#end\n")
	good("comments-with-cr-lf", "# alice\r\n\r\n"+t+"\r\n# end")
	bad("empty", "")
	bad("only-a-comment", "# "+t+"\n")
	bad("two-keys", t+"\n"+t+"\n")
	bad("key-and-other-text", t+"\nhello\n")
	bad("space-before", " "+t)
	bad("space-after", t+" \n")
	bad("tab-after", t+"\t\n")
	bad("line-with-only-a-space", t+"\n \n")
	bad("space-before-comment", " # alice\n"+t)
	bad("byte-order-mark", "\ufeff"+t)
	bad("cr-without-lf-at-the-end", t+"\r")
	bad("two-crs", t+"\r\r\n")
	bad("cr-as-line-end", "# alice\r"+t+"\n")
	bad("cr-inside-the-data", start+data[:10]+"\r"+data[10:])
	bad("lf-inside-the-data", start+data[:10]+"\n"+data[10:])
	bad("space-inside-the-data", start+data[:10]+" "+data[10:])
	bad("nul-at-the-end", t+"\x00")
	bad("padding-one", t+"=")
	bad("no-data", start)
	bad("three-parts", strings.TrimSuffix(start, "."))
	bad("five-parts", t+".")
	bad("another-version", strings.Replace(t, "hfc0", "hfc1", 1))
	bad("uppercase-start", strings.Replace(t, "hfc0", "HFC0", 1))
	bad("unknown-kind", text("secret", s.Name(), seed))
	bad("unknown-suite", text(secDec, "hybrid", seed))
	bad("suite-by-number", text(secDec, "1", seed))
	bad("kind-changed-check-kept", strings.Replace(t, secDec, secSig, 1))
	bad("suite-changed-check-kept", strings.Replace(t, s.Name(), "hybrid-p384", 1))
	bad("check-first-byte-changed", start+rewrite(data, func(b []byte) { b[len(b)-4] ^= 1 }))
	bad("check-last-byte-changed", start+rewrite(data, func(b []byte) { b[len(b)-1] ^= 1 }))
	bad("key-byte-changed", start+rewrite(data, func(b []byte) { b[5] ^= 1 }))
	bad("check-missing", start+base64.RawURLEncoding.EncodeToString(seed))
	c.alphabet(s)
	c.unusedBits()
}

func rewrite(data string, edit func([]byte)) string {
	b := must(base64.RawURLEncoding.DecodeString(data))
	edit(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// alphabet uses a seed whose text has both characters that differ between the
// two base64 alphabets.
func (c *keyCollector) alphabet(s suites.Suite) {
	seed := bytes.Repeat([]byte{0xfb, 0xff, 0xbf}, 11)[:32]
	t := text(secDec, s.Name(), seed)
	c.goodSecret("text-url-alphabet", secDec, s, must(s.PublicKey(suites.Encryption, seed)), t)
	at := strings.LastIndex(t, ".") + 1
	c.bad("text-standard-alphabet", t[:at]+strings.NewReplacer("-", "+", "_", "/").Replace(t[at:]))
}

// unusedBits covers both lengths that leave bits over in the last character.
func (c *keyCollector) unusedBits() {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for _, k := range []struct{ name, kind string }{{"s1-alice-pub", "public"}, {"s1-signer", "signing"}, {"s2-alice-pub", "p384-public"}, {"s3-signer-pub", "ml-dsa-87-public"}} {
		t := c.texts[k.name]
		if len(t[strings.LastIndex(t, ".")+1:])%4 == 0 {
			continue
		}
		last := strings.IndexByte(alphabet, t[len(t)-1])
		c.bad("text-unused-bits-"+k.kind, t[:len(t)-1]+string(alphabet[last+1]))
	}
	// A suite 1 signing seed plus its check is 68 bytes and needs one
	// padding character in the padded encoding.
	c.bad("text-padding-as-in-rfc-4648", c.texts["s1-signer"]+"=")
}

func (c *keyCollector) lengths() {
	for _, s := range suites.All() {
		alice, signer := c.key(s, "alice"), c.key(s, "signer")
		for _, k := range []struct {
			kind string
			key  []byte
		}{
			{pubEnc, alice.Public.Bytes}, {pubVer, signer.Public.Bytes}, {secDec, alice.Seed()}, {secSig, signer.Seed()},
		} {
			id := fmt.Sprintf("s%d-%s", s.Number(), k.kind)
			c.bad(id+"-one-byte-short", text(k.kind, s.Name(), k.key[:len(k.key)-1]))
			c.bad(id+"-one-byte-long", text(k.kind, s.Name(), join(k.key, []byte{0})))
		}
	}
	c.bad("s1-secret-decryption-empty", text(secDec, "hybrid-x25519", nil))
}

func (c *keyCollector) publicChecks() {
	for _, s := range suites.All() {
		key := c.key(s, "alice").Public.Bytes
		// The last coefficient sits right before the 32-byte end of the ML-KEM key.
		last := map[uint16]int{1: 1184, 2: 1568, 3: 1568}[s.Number()] - 32 - 3
		id := func(rest string) string { return fmt.Sprintf("s%d-ml-kem-%s", s.Number(), rest) }
		first3328, first3329 := bytes.Clone(key), bytes.Clone(key)
		setCoefficients(first3328, 0, 3328, 3328)
		c.goodPublic(id("coefficient-3328"), pubEnc, s, first3328, text(pubEnc, s.Name(), first3328))
		setCoefficients(first3329, 0, 3329, 0)
		c.bad(id("first-coefficient-3329"), text(pubEnc, s.Name(), first3329))
		last3329, last4095 := bytes.Clone(key), bytes.Clone(key)
		setCoefficients(last3329, last, 0, 3329)
		c.bad(id("last-coefficient-3329"), text(pubEnc, s.Name(), last3329))
		setCoefficients(last4095, last, 4095, 4095)
		c.bad(id("coefficient-4095"), text(pubEnc, s.Name(), last4095))
	}
	c.goodPublic("s1-ed25519-nonpoint-key", pubVer, suites.All()[0], c.nonpointKey(), c.texts["s1-nonpoint-pub"])
	c.x25519Checks()
	c.p384Checks()
}

// setCoefficients writes two 12-bit numbers, the lower bits first.
func setCoefficients(key []byte, at, a, b int) {
	key[at] = byte(a)
	key[at+1] = byte(a>>8 | b<<4)
	key[at+2] = byte(b >> 4)
}

func (c *keyCollector) x25519Checks() {
	s := suites.All()[0]
	key := c.key(s, "alice").Public.Bytes
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	at := func(n *big.Int) []byte {
		b := n.FillBytes(make([]byte, 32))
		for i := range 16 {
			b[i], b[31-i] = b[31-i], b[i]
		}
		return join(key[:1184], b)
	}
	plus := func(n int64) *big.Int { return new(big.Int).Add(p, big.NewInt(n)) }
	c.goodPublic("s1-x25519-p-minus-1", pubEnc, s, at(plus(-1)), text(pubEnc, s.Name(), at(plus(-1))))
	c.bad("s1-x25519-p", text(pubEnc, s.Name(), at(p)))
	c.bad("s1-x25519-p-plus-9", text(pubEnc, s.Name(), at(plus(9))))
	c.bad("s1-x25519-2^255-minus-1", text(pubEnc, s.Name(), at(plus(18))))
	high := bytes.Clone(key)
	high[len(high)-1] |= 0x80
	c.bad("s1-x25519-high-bit", text(pubEnc, s.Name(), high))
}

func (c *keyCollector) p384Checks() {
	s := suites.All()[1]
	for _, k := range []struct {
		kind string
		key  []byte
	}{{pubEnc, c.key(s, "alice").Public.Bytes}, {pubVer, c.key(s, "signer").Public.Bytes}} {
		first, point := k.key[:len(k.key)-97], k.key[len(k.key)-97:]
		bad := func(id string, point []byte) {
			c.bad("s2-"+k.kind+"-point-"+id, text(k.kind, s.Name(), join(first, point)))
		}
		bad("off-the-curve", flipLast(point))
		bad("all-zero", make([]byte, 97))
		bad("zero-with-prefix", join([]byte{4}, make([]byte, 96)))
		// 06 and 07 mark a "hybrid" point in old standards. Some libraries read it.
		bad("prefix-06-or-07", join([]byte{6 | point[96]&1}, point[1:]))
		bad("compressed-and-filled", join([]byte{2 | point[96]&1}, point[1:49], make([]byte, 48)))
		bad("x-not-reduced", join([]byte{4}, unreducedPoint()))
	}
}

// unreducedPoint returns x + p and y for a point with a very small x.
func unreducedPoint() []byte {
	curve := elliptic.P384().Params()
	for x := int64(0); ; x++ {
		n := big.NewInt(x)
		y2 := new(big.Int).Exp(n, big.NewInt(3), curve.P)
		y2.Sub(y2, new(big.Int).Mul(n, big.NewInt(3)))
		y2.Add(y2, curve.B).Mod(y2, curve.P)
		if y := new(big.Int).ModSqrt(y2, curve.P); y != nil {
			return join(number(n.Add(n, curve.P)), number(y))
		}
	}
}

func (c *keyCollector) p384Seeds() {
	s := suites.All()[1]
	first := c.key(s, "signer").Seed()[:32]
	at := func(n *big.Int) []byte { return join(first, number(n)) }
	plus := func(n int64) *big.Int { return new(big.Int).Add(order(), big.NewInt(n)) }
	c.bad("s2-signing-number-0", text(secSig, s.Name(), at(new(big.Int))))
	c.bad("s2-signing-number-n", text(secSig, s.Name(), at(order())))
	c.bad("s2-signing-number-n-plus-1", text(secSig, s.Name(), at(plus(1))))
	good := func(id string, n *big.Int) {
		public := must(s.PublicKey(suites.Signing, at(n)))
		c.goodSecret("s2-signing-number-"+id, secSig, s, public, text(secSig, s.Name(), at(n)))
	}
	good("1", big.NewInt(1))
	good("n-minus-1", plus(-1))
}
