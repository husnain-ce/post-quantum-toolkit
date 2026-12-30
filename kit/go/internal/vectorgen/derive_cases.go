// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"crypto/sha512"
	"encoding/hex"
	"fmt"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

func deriveCases(w *world) []deriveCase {
	c := &collector{world: w}
	var out []deriveCase
	for _, s := range suites.All() {
		id := func(kind string) string { return fmt.Sprintf("s%d-%s", s.Number(), kind) }
		b := c.unsigned(s).build()
		out = append(out, deriveCase{
			ID: id("file-keys"), Kind: "file-keys", Suite: s.Name(),
			FileKey: hex.EncodeToString(b.fileKey), Header: hex.EncodeToString(b.header),
			HeaderKey: hex.EncodeToString(b.headerKey), Tag: hex.EncodeToString(b.tag),
			PayloadKey: hex.EncodeToString(b.payloadKey),
		}, deriveCase{
			ID: id("unwrap"), Kind: "unwrap", Suite: s.Name(), Key: name(s, "alice"),
			Enc: hex.EncodeToString(b.entries[0].enc), Wrapped: hex.EncodeToString(b.entries[0].wrapped),
			FileKey: hex.EncodeToString(b.fileKey),
		})
		body := c.signed(s).build().body
		digest := sha512.Sum512(body)
		message, _ := signature{}.message(s, body)
		out = append(out, deriveCase{
			ID: id("signed-message"), Kind: "signed-message", Suite: s.Name(),
			BodySHA512: hex.EncodeToString(digest[:]), Message: hex.EncodeToString(message),
		})
	}
	return out
}
