// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strconv"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// A partial answer can hide a second record. Check the flags and printed
// count before drawing conclusions about the whole set.
func (r digReply) complete() bool {
	return r.authoritative && r.count == len(r.records) &&
		(r.status == "NOERROR" || r.status == "NXDOMAIN" && r.count == 0)
}

func (r digReply) mailTXT(out findings, q play.Question) {
	if !r.answered() {
		out[q] = play.Unknown
		return
	}
	if !r.complete() {
		return
	}
	texts := r.texts()
	if len(texts) == 0 {
		if r.soa && len(r.of("TXT")) == 0 && len(r.of("CNAME")) == 0 {
			out[q] = play.No
		}
		return
	}
	var a play.Answer
	switch q {
	case play.QDKIM:
		if len(texts) == 1 {
			a = dkimKey(texts[0])
		}
	case play.QMTASTS:
		a = policyRecord(texts, "v=STSv1", "id")
	case play.QTLSRPT:
		a = policyRecord(texts, "v=TLSRPTv1", "rua")
	}
	if a != "" {
		out[q] = a
	}
}

// Each tag occurs once within one record. Joining separate records can
// invent a key or policy neither publishes.
func mailTags(text string) map[string]string {
	tags := make(map[string]string)
	for field := range strings.SplitSeq(strings.TrimSuffix(strings.TrimSpace(text), ";"), ";") {
		name, value, ok := strings.Cut(field, "=")
		name = strings.TrimSpace(name)
		if _, duplicate := tags[name]; !ok || name == "" || duplicate {
			return nil
		}
		tags[name] = strings.TrimSpace(value)
	}
	return tags
}

// RFC 6376 section 3.6.1 defaults v and k to DKIM1 and rsa. An empty
// p revokes a key. A missing or unreadable p proves no such thing.
func dkimKey(text string) play.Answer {
	tags := mailTags(text)
	if version, ok := tags["v"]; ok {
		first, _, _ := strings.Cut(text, "=")
		if version != "DKIM1" || strings.TrimSpace(first) != "v" {
			return ""
		}
	}
	p, ok := tags["p"]
	if !ok {
		return ""
	}
	if p == "" {
		return play.No
	}
	if k, ok := tags["k"]; ok && k != "rsa" {
		return ""
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(p), ""))
	if err != nil {
		return ""
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if _, ok := key.(*rsa.PublicKey); err != nil || !ok {
		return ""
	}
	return play.Yes
}

// RFC 8461 section 3.1 requires the complete version field and an ID.
// Ignore unrelated TXT records, but do not choose between announcements.
func policyRecord(texts []string, version, required string) play.Answer {
	found := play.No
	for _, text := range texts {
		first, _, _ := strings.Cut(text, ";")
		if strings.TrimRight(first, " \t") != version {
			continue
		}
		value := mailTags(text)[required]
		if found == play.Yes || value == "" {
			return ""
		}
		if required == "id" {
			if len(value) > 32 {
				return ""
			}
			for _, c := range value {
				if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
					return ""
				}
			}
		}
		found = play.Yes
	}
	return found
}

// RFC 7505 section 3 requires a single MX with preference zero and
// exchange ".". A contradictory set gives no usable mail host here.
func (r digReply) mailExchange(out findings) bool {
	if !r.complete() {
		return false
	}
	records := r.of("MX")
	if len(records) == 0 {
		// An empty answer alone could be a referral. The authoritative
		// denial in the lab carries the zone's SOA.
		if r.soa && len(r.of("CNAME")) == 0 {
			out[play.QNullMX] = play.No
		}
		return false
	}
	root, mail := false, false
	for _, data := range records {
		fields := strings.Fields(data)
		if len(fields) != 2 {
			return false
		}
		pref, err := strconv.ParseUint(fields[0], 10, 16)
		if err != nil {
			return false
		}
		if fields[1] == "." {
			root = true
			if pref == 0 && len(records) == 1 {
				out[play.QNullMX] = play.Yes
				return false
			}
		}
		mail = mail || strings.EqualFold(fields[1], digMail+".")
	}
	out[play.QNullMX] = play.No
	return mail && !root
}
