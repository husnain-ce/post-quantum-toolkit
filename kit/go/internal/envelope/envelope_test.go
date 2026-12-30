// SPDX-License-Identifier: Apache-2.0 OR MIT

package envelope

import (
	"math"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/format"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/keys"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/policy"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/rules"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

func TestSealedSize(t *testing.T) {
	const fixed = 2000
	// 32754 records fit with room for a partial last piece.
	const fit = math.MaxInt32 - fixed - 32754*format.RecordOverhead
	if n, err := sealedSize(fit, fixed, math.MaxInt32); n != math.MaxInt32 || err != nil {
		t.Fatalf("last representable size: %d, %v", n, err)
	}
	if _, err := sealedSize(fit+1, fixed, math.MaxInt32); err == nil || err.Kind != rules.TooLarge {
		t.Fatalf("unrepresentable file: %v", err)
	}
	if n, err := sealedSize(format.MaxPlaintext, fixed, math.MaxInt64); n != 1<<32+65536*28+fixed || err != nil {
		t.Fatalf("4 GiB: %d, %v", n, err)
	}
}

// TestEveryFileHasItsOwnKey looks inside the wrapping. From the outside, files
// under one fixed key would look just as random.
func TestEveryFileHasItsOwnKey(t *testing.T) {
	for _, suite := range suites.All() {
		p, err := policy.New("archive", suite, false)
		if err != nil {
			t.Fatal(err)
		}
		key, err := keys.Generate(suite, suites.Encryption)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{string(make([]byte, suites.FileKeySize)): true}
		for range 20 {
			file, err := Seal(nil, WriteRequest{Policy: p, Purpose: "archive", Recipients: []*keys.Public{key.Public}, Limit: 1, Now: 1})
			if err != nil {
				t.Fatal(err)
			}
			f, err := format.Parse(file, layouts)
			if err != nil {
				t.Fatal(err)
			}
			r := f.Header.Recipients[0]
			fileKey, err := suite.Unwrap(key.Seed(), recipientInfo(suite, r.ID), r.Enc, r.Wrapped)
			if err != nil {
				t.Fatal(err)
			}
			if seen[string(fileKey)] {
				t.Fatalf("%s: a file key is zero or was used twice", suite.Name())
			}
			seen[string(fileKey)] = true
		}
	}
}
