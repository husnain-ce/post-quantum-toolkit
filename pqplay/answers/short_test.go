// SPDX-License-Identifier: Apache-2.0 OR MIT

package answers

import (
	"strings"
	"testing"
)

func TestReadShortScope(t *testing.T) {
	read := func(s string) (File, error) {
		return Read(strings.NewReader(strings.Replace(minimal, `"runs":`, `"short":`+s+`,"runs":`, 1)))
	}
	for _, bad := range []string{`null`, `{}`, `{"family":"net"}`, `{"protocols":[]}`, `{"protocols":["tls","tls"]}`,
		`{"protocols":["bad"]}`, `{"protocols":[null]}`, `{"protocols":["tls"],"family":"other"}`,
		`{"protocols":["tls"],"family":""}`, `{"protocols":["tls"],"proved":true}`, `{"protocols":["tls"],"protocols":["dns"]}`} {
		if _, err := read(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
	if f, err := read(`{"family":"net","protocols":["tls"]}`); err != nil || f.Short == nil || f.Short.Family != "net" {
		t.Fatal(f.Short, err)
	}
}
