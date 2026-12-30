// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"slices"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

const sslscanStart = `<document version="2.2.4"><ssltest host="127.0.0.1" port="20443">`
const sslscanEnd = `</ssltest></document>`

func TestSSLScanProtocolAndCipherEvidence(t *testing.T) {
	a := tool(t, "sslscan")
	if !slices.Equal(a.Protocols(), []play.Protocol{play.TLS, play.SMTP}) {
		t.Fatal(a.Protocols())
	}
	data := sample(t, "sslscan-made-up.xml")
	// Even a preferred suite says nothing about the catalogue's two
	// specific client offers, or about EHLO on a mail connection.
	for _, protocol := range a.Protocols() {
		check(t, a, protocol, data, "diagnostic", 0, result{
			play.QTLS10: play.No, play.QTLS11: play.No, play.QTLS12: play.Yes, play.QTLS13: play.Yes,
			play.QStaticRSA: play.Yes, play.Q3DES: play.Yes,
		})
	}
	check(t, a, play.TLS, data, "", 1, nil)
	check(t, a, play.SSH, data, "", 0, nil)
	check(t, a, play.TLS, "", data, 0, nil)
}

func TestSSLScanDoesNotCompleteMissingFindings(t *testing.T) {
	a := tool(t, "sslscan")
	for _, tc := range []struct {
		row  string
		want result
	}{
		{`<protocol type="tls" version="1.0" enabled="1"/>`, result{play.QTLS10: play.Yes}},
		{`<protocol type="tls" version="1.3" enabled="0"/>`, result{play.QTLS13: play.No}},
		{`<protocol type="tls" version="1.2"/>`, result{}},
		{`<protocol type="tls" version="1.2" enabled="unknown"/>`, result{}},
		{`<protocol type="tls" version="1.3-draft" enabled="1"/>`, result{}},
		{`<protocol type="ssl" version="1.0" enabled="1"/>`, result{}},
		{`<protocol version="1.2" enabled="1"/>`, result{}},
		{`<cipher status="accepted" sslversion="TLSv1.0" cipher="DES-CBC3-SHA"/>`,
			result{play.QStaticRSA: play.Yes, play.Q3DES: play.Yes}},
		{`<cipher status="preferred" sslversion="TLSv1.1" cipher="ECDHE-RSA-AES128-SHA"/>`, result{}},
		{`<cipher status="accepted" sslversion="TLSv1.2" cipher="ECDHE-RSA-DES-CBC3-SHA"/>`, result{play.Q3DES: play.Yes}},
		{`<cipher status="rejected" sslversion="TLSv1.2" cipher="AES128-SHA"/>`, result{}},
		{`<cipher sslversion="TLSv1.2" cipher="AES128-SHA"/>`, result{}},
		{`<cipher status="preferred" cipher="AES128-SHA"/>`, result{}},
		{`<cipher status="accepted" sslversion="TLSv1.3" cipher="DES-CBC3-SHA"/>`, result{}},
		{`<cipher status="preferred" sslversion="TLSv1.2" cipher="AES128-SHA-extra"/>`, result{}},
		{`<group sslversion="TLSv1.3" name="X25519MLKEM768"/>`, result{}},
		{`<cipher status="preferred" sslversion="TLSv1.3" cipher="TLS_AES_256_GCM_SHA384" curve="X25519MLKEM768"/>`, result{}},
		{`<protocol type="tls" version="1.3" enabled="?"/><protocol type="tls" version="1.2" enabled="1"/>`,
			result{play.QTLS12: play.Yes}},
		{`<protocol type="tls" version="1.2" enabled="0"/><cipher status="accepted" sslversion="TLSv1.2"/>`,
			result{play.QTLS12: play.No}},
		{`<protocol type="tls" version="1.2" enabled="0"/><cipher status="accepted" sslversion="TLSv1.2" cipher="?"/>`,
			result{play.QTLS12: play.No}},
	} {
		t.Run(tc.row, func(t *testing.T) {
			check(t, a, play.TLS, sslscanStart+tc.row+sslscanEnd, "", 0, tc.want)
		})
	}
}

func TestSSLScanRejectsUnattributableReports(t *testing.T) {
	a := tool(t, "sslscan")
	data := sample(t, "sslscan-made-up.xml")
	for _, bad := range []string{
		`<document/>`, sslscanStart + sslscanEnd,
		strings.ReplaceAll(data, "document", "other"),
		strings.Replace(data, "127.0.0.1", "other.invalid", 1),
		strings.Replace(data, "localhost", "other.invalid", 1),
		strings.Replace(data, "20443", "20444", 1),
		strings.Replace(data, ` port="20443"`, "", 1),
		strings.Replace(data, "</document>", "<ssltest/></document>", 1),
		strings.Replace(data, "</ssltest>", `<protocol type="tls" version="1.2" enabled="0"/></ssltest>`, 1),
		strings.Replace(data, `version="1.2" enabled="1"`, `version="1.2" enabled="0"`, 1),
		strings.Replace(data, `enabled="1"`, `enabled="0" enabled="1"`, 1),
		data + "trailing", strings.Split(data, "</ssltest>")[0],
	} {
		check(t, a, play.TLS, bad, "", 0, nil)
	}
}
