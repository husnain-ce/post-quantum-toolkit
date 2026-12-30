// SPDX-License-Identifier: Apache-2.0 OR MIT

package suites

import (
	"bytes"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestHKDF uses cases 1 and 3 of RFC 5869, appendix A. Case 3 has an empty salt,
// which is how the format uses HKDF.
func TestHKDF(t *testing.T) {
	secret := bytes.Repeat([]byte{0x0b}, 22)
	for _, c := range []struct{ salt, info, want string }{
		{"000102030405060708090a0b0c", "f0f1f2f3f4f5f6f7f8f9",
			"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"},
		{"", "", "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"},
	} {
		got, err := hkdf.Key(sha256.New, secret, unhex(t, c.salt), string(unhex(t, c.info)), 42)
		if err != nil || !bytes.Equal(got, unhex(t, c.want)) {
			t.Errorf("got %x, %v", got, err)
		}
	}
}

// TestSizes compares the table of the specification with what the library makes.
func TestSizes(t *testing.T) {
	for i, s := range All() {
		if int(s.Number()) != i+1 {
			t.Errorf("suite %s is at the wrong place", s.Name())
		}
		sizes := s.Sizes()
		seeds := map[Use]int{Encryption: sizes.DecryptionSeed, Signing: sizes.SigningSeed}
		publics := map[Use]int{Encryption: sizes.EncryptionKey, Signing: sizes.VerificationKey}
		public := map[Use][]byte{}
		seed := map[Use][]byte{}
		for use, want := range seeds {
			var err error
			if seed[use], public[use], err = GenerateKey(s, use); err != nil || len(seed[use]) != want {
				t.Fatalf("%s: a seed of %d bytes, %v", s.Name(), len(seed[use]), err)
			}
			if len(public[use]) != publics[use] {
				t.Fatalf("%s: a public key of %d bytes, want %d", s.Name(), len(public[use]), publics[use])
			}
			if err := s.CheckPublicKey(use, public[use]); err != nil {
				t.Errorf("%s: %v", s.Name(), err)
			}
			for _, wrong := range []int{0, want - 1, want + 1} {
				if _, err := s.PublicKey(use, make([]byte, wrong)); err == nil {
					t.Errorf("%s: a seed of %d bytes was accepted", s.Name(), wrong)
				}
			}
		}
		enc, wrapped, err := s.Wrap(public[Encryption], nil, make([]byte, FileKeySize))
		if err != nil || len(enc) != sizes.Encapsulation || len(wrapped) != WrappedSize {
			t.Errorf("%s: enc %d, wrapped %d, %v", s.Name(), len(enc), len(wrapped), err)
		}
		signature, err := s.Sign(seed[Signing], nil)
		if err != nil || len(signature) != sizes.Signature {
			t.Errorf("%s: a signature of %d bytes, %v", s.Name(), len(signature), err)
		}
		tag, _, err := s.Derive(make([]byte, FileKeySize), nil)
		if err != nil || len(tag) != sizes.Tag {
			t.Errorf("%s: a tag of %d bytes, %v", s.Name(), len(tag), err)
		}
	}
}

// TestSignerAvoidsHighS signs often enough that a missing rule shows: each
// signature would break it with a chance of one half.
func TestSignerAvoidsHighS(t *testing.T) {
	half := p384Half{}
	seed := append(make([]byte, 47), 7)
	public, err := half.publicKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	for range 64 {
		signature, err := half.sign(seed, []byte("message"))
		if err != nil {
			t.Fatal(err)
		}
		if err := half.verify(public, []byte("message"), signature); err != nil {
			t.Fatal("the writer made a signature that the reader refuses")
		}
	}
}

func TestSelfTest(t *testing.T) {
	if err := selfTest(); err != nil {
		t.Fatal(err)
	}
	ignoresContext := func(k *mldsa.PublicKey, m, s []byte, _ *mldsa.Options) error {
		return mldsa.Verify(k, m, s, &mldsa.Options{Context: "one"})
	}
	if checkContext(ignoresContext) == nil {
		t.Error("a library that ignores the context passed")
	}
	refusesAll := func(*mldsa.PublicKey, []byte, []byte, *mldsa.Options) error { return errInvalid }
	if checkContext(refusesAll) == nil {
		t.Error("a library that verifies nothing passed")
	}
}

// TestFailedSelfTestStopsSignatures puts a failed result in place of the real
// one, because the test itself cannot fail with a sound library.
func TestFailedSelfTestStopsSignatures(t *testing.T) {
	real := selfTest
	defer func() { selfTest = real }()
	for _, s := range All() {
		seed, public, err := GenerateKey(s, Signing)
		if err != nil {
			t.Fatal(err)
		}
		selfTest = real
		signature, err := s.Sign(seed, []byte("body"))
		if err != nil {
			t.Fatal(err)
		}
		selfTest = func() error { return errInvalid }
		if _, err := s.Sign(seed, []byte("body")); err == nil {
			t.Errorf("%s still signs", s.Name())
		}
		if err := s.Verify(public, []byte("body"), signature); err == nil {
			t.Errorf("%s still verifies", s.Name())
		}
	}
}
