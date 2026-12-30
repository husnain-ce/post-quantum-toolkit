// SPDX-License-Identifier: Apache-2.0 OR MIT

package play

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestLabKeysAreFresh(t *testing.T) {
	// Compare public keys, since two certificates can differ in other fields.
	publicKeys := func() map[string][]byte {
		lab, err := NewLab()
		if err != nil {
			t.Fatal(err)
		}
		block, rest := pem.Decode(lab.CAPEM())
		if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
			t.Fatal("expected just the public CA certificate")
		}
		ca, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !ca.IsCA {
			t.Fatalf("invalid authority certificate: %v", err)
		}
		keys := map[string][]byte{"authority": ca.RawSubjectPublicKeyInfo}
		for _, kind := range []string{"p256", "p384", "rsa1024", "rsa2048", "ed25519"} {
			pair, err := lab.Cert(CertSpec{Key: kind})
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			keys[kind] = leaf.RawSubjectPublicKeyInfo
		}
		return keys
	}
	first, second := publicKeys(), publicKeys()
	for kind, key := range first {
		if bytes.Equal(key, second[kind]) {
			t.Errorf("%s key reused across labs", kind)
		}
	}
}
