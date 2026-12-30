// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

func TestBatch(t *testing.T) {
	key, err := hfc.GenerateDecryptionKey(hfc.HybridX25519)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := hfc.NewPolicy("a", hfc.HybridX25519, false)
	if err != nil {
		t.Fatal(err)
	}
	data, err := hfc.Seal([]byte("a"), hfc.SealOptions{Policy: policy, Purpose: "a",
		Now: time.Unix(1, 0), To: []*hfc.EncryptionKey{key.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(batch{
		Files: [][]byte{nil, data}, Policies: []string{policy.String()},
		Decrypt: map[string]string{"k": key.SecretText()},
		Calls:   []call{{0, 0, "a", "k", "", 1, 1}, {1, 0, "a", "k", "", 1, 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(bytes.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("bad-file\nok 1 %x hybrid-x25519 %x 1 1 a - %s\n",
		sha256.Sum256([]byte("a")), data[6:38], key.Public().ID())
	if out.String() != want {
		t.Fatalf("wrong batch results %q", out.String())
	}
}
