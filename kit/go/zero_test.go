// SPDX-License-Identifier: Apache-2.0 OR MIT

package hfc

import (
	"fmt"
	"testing"
)

func TestEmptyAccessors(t *testing.T) {
	for _, missing := range []bool{false, true} {
		p, enc, verify := &Policy{}, &EncryptionKey{}, &VerificationKey{}
		dec, sign := &DecryptionKey{}, &SigningKey{}
		if missing {
			p, enc, verify, dec, sign = nil, nil, nil, nil, nil
		}
		t.Run(fmt.Sprintf("policy/nil=%v", missing), func(t *testing.T) {
			if p.ID() != (ID{}) || p.Version() != 0 || p.String() != "[empty policy]" || p.SignsAny() {
				t.Error("empty policy has fields")
			}
			if yes, err := p.RequiresSignature("p"); yes || KindOf(err) != BadArgument {
				t.Error("empty policy accepted")
			}
		})
		for _, k := range []interface {
			ID() ID
			Suite() string
			String() string
		}{enc, verify} {
			t.Run(fmt.Sprintf("%T/nil=%v", k, missing), func(t *testing.T) {
				if k.ID() != (ID{}) || k.Suite() != "" || k.String() != "[empty key]" {
					t.Error("empty key has fields")
				}
			})
		}
		t.Run(fmt.Sprintf("public/nil=%v", missing), func(t *testing.T) {
			if dec.Public() != nil || sign.Public() != nil {
				t.Error("empty key has a public half")
			}
		})
		for _, k := range []interface {
			SecretText() string
			String() string
			MarshalText() ([]byte, error)
		}{dec, sign} {
			t.Run(fmt.Sprintf("%T/nil=%v", k, missing), func(t *testing.T) {
				printed, err := k.MarshalText()
				if err != nil || string(printed) != "[empty key]" || k.String() != "[empty key]" || k.SecretText() != "" {
					t.Error("unexpected text for empty key")
				}
			})
		}
	}
}

func TestNilError(t *testing.T) {
	var e *Error
	if KindOf(e) != "" || e.Error() != "<nil>" {
		t.Error("typed nil error has a kind or message")
	}
}

func TestZeroLimitUsesDefault(t *testing.T) {
	s := newSetup(t, Pure1024, false, 1)
	s.seal.MaxPlaintext, s.open.MaxPlaintext = 0, 0
	file := check[[]byte](t)(Seal([]byte("x"), s.seal))
	opened := check[*Opened](t)(Open(file, s.open))
	if string(opened.Plaintext) != "x" || MaxFile(0) != MaxFile(DefaultMaxPlaintext) {
		t.Fatal("zero did not select the default limit")
	}
}
