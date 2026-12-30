// SPDX-License-Identifier: Apache-2.0 OR MIT

package suites

import (
	"encoding/hex"
	"testing"
)

// The two worked examples of RFC 10073, appendix D. They use a label that
// this format does not, but the same construction.
func TestRFC10073Examples(t *testing.T) {
	const (
		label  = "COMPSIG-MLDSA65-ECDSA-P256-SHA512"
		start  = "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
		digest = "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"
	)
	body := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	for context, middle := range map[string]string{
		"":                                 "00",
		"\x08\x13\x06\x12\x05\x16\x26\x23": "080813061205162623",
	} {
		if got := hex.EncodeToString(representative(label, context, body)); got != start+middle+digest {
			t.Errorf("context %x gives %s", context, got)
		}
	}
}
