// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func nmapScript(p play.Protocol) string {
	if p == play.SSH {
		return "ssh2-enum-algos"
	}
	return "ssl-enum-ciphers"
}

func nmapCommand(p play.Protocol, _ bool) []string {
	// The scenario's port is allocated by the lab. The scripts' usual
	// service/port rules need not match it.
	args := []string{"nmap", "-n", "-Pn", "-sT", "-p", "{port}", "--script", "+" + nmapScript(p)}
	if p == play.TLS {
		args = append(args, "--script-args", "tls.servername="+play.Host)
	}
	return append(args, "-oX", "-", loopback)
}

type nmapTable struct {
	Key    string      `xml:"key,attr"`
	Text   string      `xml:",chardata"`
	Other  []struct{}  `xml:",any"`
	Tables []nmapTable `xml:"table"`
	Elems  []struct {
		Key   string `xml:"key,attr"`
		Value string `xml:",chardata"`
	} `xml:"elem"`
}

type nmapReport struct {
	XMLName xml.Name `xml:"nmaprun"`
	Scanner string   `xml:"scanner,attr"`
	Hosts   []struct {
		Addresses []struct {
			Addr string `xml:"addr,attr"`
		} `xml:"address"`
		Ports []struct {
			ID       int    `xml:"portid,attr"`
			Protocol string `xml:"protocol,attr"`
			State    struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Scripts []struct {
				ID     string      `xml:"id,attr"`
				Tables []nmapTable `xml:"table"`
			} `xml:"script"`
		} `xml:"ports>port"`
	} `xml:"host"`
	Finished []struct {
		Exit string `xml:"exit,attr"`
	} `xml:"runstats>finished"`
}

// Check the whole stream before decoding recursive tables. Unmarshal
// alone stops after one root and silently accepts duplicate attributes.
func validXML(data []byte) bool {
	d := xml.NewDecoder(bytes.NewReader(data))
	depth, roots := 0, 0
	inElem := false
	for {
		token, err := d.Token()
		if err != nil {
			return err == io.EOF && roots == 1 && depth == 0
		}
		switch tok := token.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
			}
			depth++
			if roots != 1 || depth > 16 || inElem || tok.Name.Space != "" {
				return false
			}
			inElem = tok.Name.Local == "elem"
			seen := make(map[xml.Name]bool)
			for _, attr := range tok.Attr {
				if attr.Name.Space != "" || seen[attr.Name] {
					return false
				}
				seen[attr.Name] = true
			}
		case xml.EndElement:
			depth--
			inElem = false
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(tok)) != 0 {
				return false
			}
		}
	}
}

func parseNmap(t Target, stdout, _ []byte) (findings, error) {
	var report nmapReport
	if !validXML(stdout) || xml.Unmarshal(stdout, &report) != nil || report.Scanner != "nmap" ||
		len(report.Hosts) != 1 || len(report.Finished) != 1 || report.Finished[0].Exit != "success" {
		return nil, errors.New("expected a complete single-host Nmap XML report")
	}
	host := report.Hosts[0]
	if len(host.Addresses) != 1 || host.Addresses[0].Addr != loopback || len(host.Ports) != 1 {
		return nil, errors.New("expected one loopback port")
	}
	port := host.Ports[0]
	p := t.Protocol
	if port.Protocol != "tcp" || port.ID != t.Port || port.State.State != "open" ||
		len(port.Scripts) != 1 || port.Scripts[0].ID != nmapScript(p) || len(port.Scripts[0].Tables) == 0 {
		return nil, errors.New("missing Nmap script result for the scenario port")
	}
	// Ignore the free text in script@output. Only use structured tables.
	tables := port.Scripts[0].Tables
	if p == play.SSH {
		return nmapSSH(tables)
	}
	return nmapTLS(tables)
}

func nmapSSH(tables []nmapTable) (findings, error) {
	out := findings{}
	// ssh2-enum-algos.nse output() splits the server's entire
	// server_host_key_algorithms name-list without filtering. This
	// settles the offer of ssh-rsa, including its absence. The script
	// stops at KEXINIT, so kex_algorithms cannot prove a successful KEX.
	bad := errors.New("invalid Nmap host key list")
	for _, table := range tables {
		if table.Key != "server_host_key_algorithms" {
			continue
		}
		if len(table.Elems) == 0 || len(table.Tables) != 0 || len(table.Other) != 0 ||
			strings.TrimSpace(table.Text) != "" || out[play.QSSHHostRSA1] != "" {
			return nil, bad
		}
		out[play.QSSHHostRSA1] = play.No
		for _, e := range table.Elems {
			if e.Key != "" || e.Value == "" || len(e.Value) > 64 {
				return nil, bad
			}
			for _, r := range e.Value {
				if r < '!' || r > '~' || r == ',' {
					return nil, bad
				}
			}
			if e.Value == "ssh-rsa" {
				out[play.QSSHHostRSA1] = play.Yes
			}
		}
	}
	return out, nil
}

func nmapTLS(tables []nmapTable) (findings, error) {
	out := findings{}
	for _, version := range tables {
		q := tlsVersions[version.Key]
		if q == "" {
			continue
		}
		for _, group := range version.Tables {
			if group.Key != "ciphers" {
				continue
			}
			for _, row := range group.Tables {
				name, info := "", ""
				for _, e := range row.Elems {
					switch e.Key {
					case "name":
						if name != "" {
							return nil, errors.New("duplicate Nmap cipher name")
						}
						name = e.Value
					case "kex_info":
						if info != "" {
							return nil, errors.New("duplicate Nmap key exchange")
						}
						info = e.Value
					}
				}
				// ssl-enum-ciphers reports the suites it says were
				// accepted under TLSv1.x/ciphers/table/name.
				if row.Key != "" || !strings.HasPrefix(name, "TLS_") || strings.ContainsAny(name, " \t\n\r") {
					return nil, errors.New("invalid Nmap cipher entry")
				}
				out[q] = play.Yes
				if q == play.QTLS13 {
					// tls.lua sends an empty key share. kex_info can
					// describe a retry, not a negotiated group.
					continue
				}
				recordCipher(out, name)
				// For ECDHE_RSA a curve in kex_info comes from
				// ServerKeyExchange. With ECDSA the same field may
				// instead hold the certificate's curve.
				if strings.HasPrefix(name, "TLS_ECDHE_RSA_WITH_") {
					switch info {
					case "ecdh_x25519":
						out[play.QX25519] = play.Yes
					case "secp256r1":
						out[play.QP256] = play.Yes
					}
				}
			}
		}
	}
	return out, nil
}
