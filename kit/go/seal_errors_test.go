// SPDX-License-Identifier: Apache-2.0 OR MIT

package hfc

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"
)

func TestSealErrorOrder(t *testing.T) {
	data := check[[]byte](t)(os.ReadFile("../vectors/seal-errors.json"))
	var cases [][3]string
	if err := json.Unmarshal(data, &cases); err != nil || len(cases) != 126 {
		t.Fatalf("seal cases: %d, %v", len(cases), err)
	}
	base := newSetup(t, Pure1024, true, 65).seal
	other := newSetup(t, HybridX25519, true, 1).seal
	plain := newSetup(t, Pure1024, false, 1).seal.Policy
	for _, row := range cases {
		has := func(name string) bool { return slices.Contains(row[:2], name) }
		o := base
		o.MaxPlaintext = 1
		if has("extra") {
			o.Policy = plain
		}
		if !has("many") {
			o.To = slices.Clone(base.To[:1])
		} else {
			o.To = slices.Clone(base.To)
		}
		for _, fault := range row[:2] {
			switch fault {
			case "policy":
				o.Policy = nil
			case "time-low":
				o.Now = time.Unix(0, 0)
			case "time-high":
				o.Now = time.Unix(253402300800, 0)
			case "limit-low":
				o.MaxPlaintext = -1
			case "limit-high":
				o.MaxPlaintext = 1<<32 + 1
			case "none":
				o.To = nil
			case "bad-recipient":
				o.To = append(o.To, nil)
			case "bad-signer":
				o.Sign = &SigningKey{}
			case "purpose":
				o.Purpose = "unknown"
			case "recipient-suite":
				o.To[0] = other.To[0]
			case "duplicate":
				o.To = append(o.To, o.To[0])
			case "missing":
				o.Sign = nil
			case "signer-suite":
				o.Sign = other.Sign
			case "many", "extra", "size", "":
			default:
				t.Fatal(fault)
			}
		}
		content := []byte("a")
		if has("size") {
			content = []byte("ab")
		}
		if got, err := Seal(content, o); got != nil || KindOf(err) != Kind(row[2]) {
			t.Errorf("%v: got %v", row, err)
		}
	}
}
