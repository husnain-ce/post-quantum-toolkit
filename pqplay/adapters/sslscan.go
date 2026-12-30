// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"encoding/xml"
	"errors"
	"strconv"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// XML on stdout, as the source of sslscan 2.2.5 writes it. The sample is
// made up and the tool was not run.
// Only direct children of the one lab result can give answers.
// Both XML passes take linear time and space in the bounded report.
func sslscanCommand(p play.Protocol, _ bool) []string {
	args := []string{"sslscan", "--xml=-", "--sni-name=" + play.Host}
	if p == play.SMTP {
		args = append(args, "--starttls-smtp")
	}
	return append(args, loopback+":{port}")
}

type sslscanTest struct {
	Host      string `xml:"host,attr"`
	SNI       string `xml:"sniname,attr"`
	Port      string `xml:"port,attr"`
	Protocols []struct {
		Type    string `xml:"type,attr"`
		Version string `xml:"version,attr"`
		Enabled string `xml:"enabled,attr"`
	} `xml:"protocol"`
	Ciphers []struct {
		Version string `xml:"sslversion,attr"`
		Status  string `xml:"status,attr"`
		Name    string `xml:"cipher,attr"`
	} `xml:"cipher"`
	Groups []struct{} `xml:"group"`
}

func parseSSLScan(t Target, stdout, _ []byte) (findings, error) {
	var report struct {
		XMLName xml.Name      `xml:"document"`
		Tests   []sslscanTest `xml:"ssltest"`
	}
	if !validXML(stdout) || xml.Unmarshal(stdout, &report) != nil || len(report.Tests) != 1 {
		return nil, errors.New("expected one complete sslscan XML result")
	}
	r := report.Tests[0]
	if r.Host != loopback || r.Port != strconv.Itoa(t.Port) || (r.SNI != "" && r.SNI != t.Host) {
		return nil, errors.New("sslscan target mismatch")
	}
	if len(r.Protocols)+len(r.Ciphers)+len(r.Groups) == 0 {
		return nil, errors.New("missing sslscan results")
	}
	out := findings{}
	for _, row := range r.Protocols {
		if row.Type != "tls" {
			continue
		}
		q := tlsVersions["TLSv"+row.Version]
		if q == "" || (row.Enabled != "0" && row.Enabled != "1") {
			continue
		}
		a := play.No
		if row.Enabled == "1" {
			a = play.Yes
		}
		if prev := out[q]; prev != "" && prev != a {
			return nil, errors.New("conflicting sslscan protocol results")
		}
		out[q] = a
	}
	// A preferred suite also counts as accepted. Neither that label nor
	// a group list tells us how a particular client would negotiate.
	for _, row := range r.Ciphers {
		q := tlsVersions[row.Version]
		if q == "" || q == play.QTLS13 || (row.Status != "accepted" && row.Status != "preferred") {
			continue
		}
		if recordCipher(out, row.Name) && out[q] == play.No {
			return nil, errors.New("sslscan lists an accepted cipher for a disabled version")
		}
	}
	return out, nil
}
