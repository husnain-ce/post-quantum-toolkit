// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"encoding/base64"
	"strings"
	"testing"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

func TestDriver(t *testing.T) {
	k, err := hfc.GenerateDecryptionKey(hfc.HybridX25519)
	if err != nil {
		t.Fatal(err)
	}
	p, err := hfc.NewPolicy("a", hfc.HybridX25519, false)
	if err != nil {
		t.Fatal(err)
	}
	r := request{Op: "seal", Policy: p.String(), Purpose: "a", Now: 301, File: []byte("abc"),
		Recipients: []string{k.Public().String()}}
	line, err := run(r)
	if err != nil || !strings.HasPrefix(line, "sealed ") {
		t.Fatalf("seal failed: %v", err)
	}
	r.File, err = base64.StdEncoding.DecodeString(strings.TrimPrefix(line, "sealed "))
	if err != nil {
		t.Fatal(err)
	}
	r.Op, r.Key, r.Now, r.Limit = "open", k.SecretText(), 1, 3
	digest, err := run(r)
	if err != nil || digest != "ok 3 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("open gave %q, %v", digest, err)
	}
	r.Limit--
	if _, err := run(r); hfc.KindOf(err) != hfc.TooLarge {
		t.Fatalf("expected too-large, got %v", err)
	}
}

func TestBadText(t *testing.T) {
	for op, want := range map[string]hfc.Kind{"policy": hfc.BadPolicy, "key": hfc.BadKey} {
		if _, err := run(request{Op: op, Text: "?"}); hfc.KindOf(err) != want {
			t.Fatalf("%s error: %v", op, err)
		}
	}
}
