// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"slices"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

const auditStart = `{"target":"127.0.0.1:20443",`

func TestSSHAuditOfferEvidence(t *testing.T) {
	a := tool(t, "ssh-audit")
	if !slices.Equal(a.Protocols(), []play.Protocol{play.SSH}) {
		t.Fatal(a.Protocols())
	}
	data := sample(t, "ssh-audit-made-up.json")
	for _, code := range []int{0, 2, 3} {
		check(t, a, play.SSH, data, "diagnostic", code, result{
			play.QSSHAES128CBC: play.Yes, play.QSSHHostDSA: play.Yes, play.QSSHHostEd25519: play.Yes,
			play.QSSHHMACSHA196: play.Yes, play.QSSHGroup1: play.Yes,
		})
	}
	for _, code := range []int{1, 4, 5, 127} {
		check(t, a, play.SSH, data, "", code, nil)
	}
	check(t, a, play.TLS, data, "", 0, nil)
	check(t, a, play.SSH, "", data, 0, nil)
}

func TestSSHAuditNamesAreExactAndScoped(t *testing.T) {
	a := tool(t, "ssh-audit")
	for _, tc := range []struct {
		fields string
		want   result
	}{
		{`"key":[{"algorithm":"ssh-rsa"}]`, result{play.QSSHHostRSA1: play.Yes}},
		{`"key":[{"algorithm":"rsa-sha2-256"},{"algorithm":"rsa-sha2-512"}]`, result{}},
		{`"key":[{"algorithm":"ssh-ed25519-cert-v01@openssh.com"}]`, result{}},
		{`"key":[{},{"algorithm":null},{"algorithm":42},{"algorithm":"ssh-dss"}]`, result{play.QSSHHostDSA: play.Yes}},
		{`"key":[{"Algorithm":"ssh-rsa"},{"algorithm":"SSH-RSA"}]`, result{}},
		{`"key":[{"algorithm":"unknown","notes":{"warn":["ssh-rsa"]}}]`, result{}},
		{`"key":[],"mac":[],"enc":[],"kex":[]`, result{}},
		{`"enc":[{"algorithm":"aes128-ctr"}],"mac":[{"algorithm":"hmac-sha1-96-extra"}]`, result{}},
		{`"kex":[{"algorithm":"diffie-hellman-group14-sha1"}]`, result{}},
		{`"kex":[{"algorithm":"ssh-rsa"}],"key":[{"algorithm":"aes128-cbc"}]`, result{}},
		{`"enc":[{"algorithm":"hmac-sha1-96"}],"mac":[{"algorithm":"aes128-cbc"}]`, result{}},
		{`"kex":[{"algorithm":"sntrup761x25519-sha512"},{"algorithm":"mlkem768x25519-sha256"}]`, result{}},
		{`"kex":[{"algorithm":"mlkem768x25519-sha256"},{"algorithm":"sntrup761x25519-sha512"}]`, result{}},
		{`"key":[],"recommendations":{"add":{"key":["ssh-ed25519"]}},"fingerprints":[{"hostkey":"ssh-rsa"}]`, result{}},
	} {
		t.Run(tc.fields, func(t *testing.T) {
			check(t, a, play.SSH, auditStart+tc.fields+"}", "", 0, tc.want)
		})
	}
}

func TestSSHAuditRejectsDamagedOrMixedReports(t *testing.T) {
	a := tool(t, "ssh-audit")
	data := sample(t, "ssh-audit-made-up.json")
	for _, bad := range []string{
		`{}`, "null", "[" + data + "]",
		`{"target":"127.0.0.1:20443"}`,
		`{"key":[]}`, `{"target":"127.0.0.1","key":[]}`,
		`{"host":"127.0.0.1","port":20443,"key":[]}`, `{"client_ip":"127.0.0.1:20443","key":[]}`,
		strings.Replace(data, "127.0.0.1", "other.invalid", 1),
		strings.Replace(data, "20443", "20444", 1),
		auditStart + `"key":{},"mac":[{"algorithm":"hmac-sha1-96"}]}`,
		auditStart + `"key":null}`,
		auditStart + `"mac":[null],"key":[]}`,
		auditStart + `"enc":[],"kex":null}`,
		auditStart + `"key":[{"algorithm":"ssh-rsa","algorith\u006d":"ssh-dss"}]}`,
		auditStart + `"key":[{"algorithm":"ssh-rsa"}],"error":"interrupted"}`,
		auditStart + `"key":[{"algorithm":"ssh-rsa"}],"key":[]}`,
		data + "trailing", strings.TrimSpace(data)[:len(strings.TrimSpace(data))-1],
	} {
		// A warning exit status alone cannot establish completion.
		for _, code := range []int{0, 2, 3} {
			check(t, a, play.SSH, bad, "", code, nil)
		}
	}
}
