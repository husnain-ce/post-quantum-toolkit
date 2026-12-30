// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func testsslCommand(p play.Protocol, withCA bool) []string {
	// The JSON needs a file of its own. testssl.sh writes to both stdout
	// and stderr, and one of its warnings in the middle makes it unreadable.
	//
	// With "batch" it exits at its first warning, for instance when its
	// OpenSSL cannot connect, though its own sockets still can.
	args := []string{"testssl.sh", "--warnings", "off", "--nodns", "none", "--ip", loopback,
		"--protocols", "--fs", "--server-defaults", "--server-preference",
		"--mapping", "iana", "--jsonfile-pretty", ReportFile}
	if withCA {
		args = append(args, "--add-ca", "{ca}")
	}
	if p == play.SMTP {
		args = append(args, "--starttls", "smtp")
	}
	return append(args, play.Host+":{port}")
}

type entry struct {
	ID       string  `json:"id"`
	Severity string  `json:"severity"`
	Finding  *string `json:"finding"`
}

type testsslResult struct {
	entry               // a warning written before the target has only these fields
	Host        string  `json:"targetHost"`
	IP          string  `json:"ip"`
	Port        string  `json:"port"`
	Service     string  `json:"service"`
	Protocols   []entry `json:"protocols"`
	Preferences []entry `json:"serverPreferences"`
	FS          []entry `json:"fs"`
	Defaults    []entry `json:"serverDefaults"`
}

func parseTestSSL(t Target, stdout, stderr []byte) (findings, error) {
	data := stderr
	if len(data) == 0 {
		data = stdout // also accept a standalone pretty JSON file
	}
	var report struct {
		Results  []testsslResult `json:"scanResult"`
		ScanTime int             `json:"scanTime"` // fileout_json_footer writes a string on interruption
	}
	valid := validJSON(data) && json.Unmarshal(data, &report) == nil && report.ScanTime > 0
	report.Results = slices.DeleteFunc(report.Results, func(r testsslResult) bool {
		return r.ID != "" && r.Finding != nil && r.Host == ""
	})
	if !valid || len(report.Results) != 1 {
		return nil, errors.New("expected a complete testssl.sh report for one target")
	}
	r := report.Results[0]
	if r.Host != t.Host || r.IP != loopback || r.Port != strconv.Itoa(t.Port) ||
		(t.Protocol == play.SMTP) != (r.Service == "smtp") {
		return nil, errors.New("testssl.sh target mismatch")
	}
	if len(r.Protocols)+len(r.Preferences)+len(r.FS)+len(r.Defaults) == 0 {
		return nil, errors.New("missing testssl.sh results")
	}
	for _, section := range [][]entry{r.Protocols, r.Preferences, r.FS, r.Defaults} {
		for _, e := range section {
			if e.ID == "" || e.Finding == nil {
				return nil, errors.New("incomplete testssl.sh finding")
			}
		}
	}
	out := findings{}
	// run_protocols writes one id per version. It sometimes repeats
	// the id for an extra warning, which is not itself a version verdict.
	for _, e := range r.Protocols {
		q := testsslVersions[e.ID]
		if q == "" {
			continue
		}
		a := protocolAnswer(q, *e.Finding)
		if a == "" {
			continue
		}
		if prev := out[q]; prev != "" && prev != a {
			return nil, errors.New("conflicting testssl.sh protocol findings")
		}
		out[q] = a
	}
	// run_fs lists KEMs and classical curves separately. Its loops can
	// stop early, so missing names never give negative answers.
	for _, e := range r.FS {
		switch e.ID {
		case "FS_KEMs":
			if e.Severity != "OK" {
				continue
			}
			for name := range strings.FieldsSeq(*e.Finding) {
				recordKEM(out, name)
			}
		case "FS_ECDHE_curves":
			switch e.Severity {
			case "OK", "INFO", "LOW", "MEDIUM":
			default:
				continue
			}
			for name := range strings.FieldsSeq(*e.Finding) {
				switch name {
				case "prime256v1":
					out[play.QP256] = play.Yes
				case "X25519":
					out[play.QX25519] = play.Yes
				}
			}
		}
	}
	// ciphers_by_strength and cipher_pref_check list individual suites.
	// The combined category 3DES_IDEA cannot identify 3DES.
	for _, e := range r.Preferences {
		if e.Severity != "INFO" {
			continue
		}
		switch e.ID {
		case "supportedciphers_TLSv1", "supportedciphers_TLSv1_1", "supportedciphers_TLSv1_2",
			"cipherorder_TLSv1", "cipherorder_TLSv1_1", "cipherorder_TLSv1_2":
			for name := range strings.FieldsSeq(*e.Finding) {
				recordCipher(out, name)
			}
		}
	}
	// Numbered certificate findings can describe different leaves. Only
	// use the unnumbered serverDefaults fields for a single leaf.
	for _, e := range r.Defaults {
		q, a := certificateAnswer(e)
		if a == "" {
			continue
		}
		if prev := out[q]; prev != "" && prev != a {
			return nil, errors.New("conflicting testssl.sh certificate findings")
		}
		out[q] = a
	}
	return out, nil
}

var testsslVersions = map[string]play.Question{
	"TLS1": play.QTLS10, "TLS1_1": play.QTLS11, "TLS1_2": play.QTLS12, "TLS1_3": play.QTLS13,
}

var (
	withFinal  = regexp.MustCompile(`^offered with (draft (1[89]|2[0-8]), )*final$`)
	downgraded = regexp.MustCompile(`^not offered, and downgraded to (SSLv3|TLSv1\.[0-2]) rather than TLSv1\.[0-2]$`)
)

func protocolAnswer(q play.Question, s string) play.Answer {
	switch s {
	case "offered", "offered (deprecated)":
		return play.Yes
	case "not offered", "not offered, and downgraded to SSL",
		"TLSv1.1 is not offered, and downgraded to a weaker protocol",
		"not offered and downgraded to a weaker protocol", "not offered + downgraded to weaker protocol":
		return play.No
	case "not tested due to lack of local support", "likely not offered", "unexpected results",
		"supported but couldn't detect a cipher (may need debugging)":
		return play.Unknown
	}
	switch {
	case q == play.QTLS13 && withFinal.MatchString(s):
		return play.Yes
	case downgraded.MatchString(s):
		return play.No
	case strings.HasPrefix(s, "connection failed rather than downgrading to "):
		return play.Unknown
	}
	return ""
}

var (
	rsaBits      = regexp.MustCompile(`^RSA ([1-9][0-9]{0,5}) bits( \(Odd\))?( \(exponent is [0-9]+\))?$`)
	unexpired    = regexp.MustCompile(`^([0-9]+ >= [0-9]+ days|expires < [0-9]+ days \([0-9]+\))$`)
	classicalSig = regexp.MustCompile(`^((ECDSA|DSA|RSASSA-PSS) with SHA(1|224|256|384|512)|SHA(1|224|256|384|512) with RSA|Ed25519|Ed448|MD[245])$`)
)

func certificateAnswer(e entry) (play.Question, play.Answer) {
	s := *e.Finding
	switch e.ID {
	case "cert_keySize":
		// Only the RSA modulus length answers the weak RSA key question.
		if m := rsaBits.FindStringSubmatch(s); m != nil {
			bits, _ := strconv.Atoi(m[1])
			if bits < 2048 {
				return play.QCertWeakKey, play.Yes
			}
			return play.QCertWeakKey, play.No
		}
		if e.Severity == "cannot be determined" || strings.Contains(s, ", unknown public key algorithm ") {
			return play.QCertWeakKey, play.Unknown
		}
	case "cert_expirationStatus":
		if s == "expired" {
			return play.QCertExpired, play.Yes
		}
		if unexpired.MatchString(s) {
			return play.QCertExpired, play.No
		}
	case "cert_signatureAlgorithm":
		// This is the issuer's signature, independent of the leaf key.
		if pqSig.MatchString(s) {
			return play.QCertPQ, play.Yes
		}
		if classicalSig.MatchString(s) {
			return play.QCertPQ, play.No
		}
	case "cert_trust":
		// The leading finding is the name check. Any parenthesised
		// comparison is for a separate connection without SNI.
		name, _, _ := strings.Cut(s, " (")
		switch name {
		case "certificate does not match supplied URI":
			return play.QCertName, play.No
		case "Ok via SAN", "Ok via SAN wildcard", "Ok via SAN and CN", "Ok via SAN wildcard and CN",
			"Ok via CN wildcard and SAN", "Ok via SAN wildcard and CN wildcard":
			return play.QCertName, play.Yes
		}
	}
	return "", ""
}

// encoding/json accepts duplicate fields (including differently cased
// struct keys) and replaces malformed UTF-8. Check the testssl.sh report before
// decoding so that a later result cannot silently overwrite an earlier one.
func validJSON(data []byte) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 16 {
			return false
		}
		token, err := d.Token()
		if err != nil {
			return false
		}
		if token != json.Delim('{') && token != json.Delim('[') {
			return true
		}
		seen := make(map[string]bool)
		for d.More() {
			if token == json.Delim('{') {
				k, err := d.Token()
				key, ok := k.(string)
				key = strings.ToUpper(key)
				if err != nil || !ok || seen[key] {
					return false
				}
				seen[key] = true
			}
			if !value(depth + 1) {
				return false
			}
		}
		_, err = d.Token()
		return err == nil
	}
	if !utf8.Valid(data) || !value(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}
