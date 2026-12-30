// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func opensslCommand(p play.Protocol, withCA bool) []string {
	// -status asks for a stapled OCSP response. It changes no other answer.
	args := []string{"openssl", "s_client", "-status", "-no_ign_eof", "-connect", loopback + ":{port}",
		"-servername", play.Host, "-verify_hostname", play.Host}
	if withCA {
		args = append(args, "-CAfile", "{ca}")
	}
	if p == play.SMTP {
		args = append(args, "-starttls", "smtp")
	}
	return args
}

// now is replaced by tests, which read recorded certificates.
var now = time.Now

var opensslVersions = map[string]play.Question{
	"TLSv1": play.QTLS10, "TLSv1.1": play.QTLS11,
	"TLSv1.2": play.QTLS12, "TLSv1.3": play.QTLS13,
}

// opensslSummary is what s_client prints about one handshake before any
// data from the server.
type opensslSummary struct {
	cipher string
	fields map[string]string
	chain  []opensslCert // in the order the server sent them
}

type opensslCert struct{ subject, issuer, notAfter, signature string }

// readOpenSSL reads standard output up to the end of the summary. What
// follows the summary can be bytes from the server, so it is never read.
func readOpenSSL(stdout []byte) (opensslSummary, error) {
	s := opensslSummary{fields: map[string]string{}}
	bad := errors.New("expected one OpenSSL connection summary")
	// One connection, so that two runs written together are not read as one.
	if connected := "\n" + string(stdout); strings.Count(connected, "\nCONNECTED(") != 1 {
		return s, bad
	}
	section := ""
	for line := range strings.SplitSeq(string(stdout), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "---" {
			if s.cipher != "" {
				return s, nil
			}
			section = ""
			continue
		}
		if line == "Certificate chain" {
			if len(s.chain) != 0 {
				return s, bad
			}
			section = "chain"
			continue
		}
		if section == "chain" {
			// " 0 s:name", "   i:name", "   v:NotBefore: a; NotAfter: b"
			if number, subject, ok := strings.Cut(strings.TrimSpace(line), " s:"); ok {
				if number != strconv.Itoa(len(s.chain)) {
					return s, bad
				}
				s.chain = append(s.chain, opensslCert{subject: subject})
			} else if len(s.chain) != 0 {
				last := &s.chain[len(s.chain)-1]
				if issuer, ok := strings.CutPrefix(line, "   i:"); ok {
					last.issuer = issuer
				} else if info, ok := strings.CutPrefix(line, "   a:PKEY: "); ok {
					if last.signature != "" {
						return s, bad
					}
					_, last.signature, _ = strings.Cut(info, "; sigalg: ")
				} else if dates, ok := strings.CutPrefix(line, "   v:"); ok {
					_, last.notAfter, _ = strings.Cut(dates, "NotAfter: ")
				}
			}
			continue
		}
		if rest, ok := strings.CutPrefix(line, "New, "); ok {
			_, cipher, found := strings.Cut(rest, ", Cipher is ")
			if !found || s.cipher != "" || cipher == "" || cipher == "(NONE)" || strings.ContainsAny(cipher, " \t\x00") {
				return s, bad
			}
			s.cipher = cipher
			continue
		}
		switch {
		case line == "OCSP response: no OCSP response received", line == "OCSP response: no response sent",
			line == "OCSP responses: no responses sent":
			s.fields["stapled"] = "no"
		case strings.HasPrefix(line, "    OCSP Response Status: successful "):
			s.fields["stapled"] = "yes"
		}
		key, value, ok := strings.Cut(strings.TrimPrefix(line, "    "), ": ")
		if !ok {
			continue
		}
		switch key {
		case "Protocol", "Negotiated TLS1.3 group", "Peer Temp Key", "Verification",
			"Verification error", "Verified peername", "Extended master secret":
			if value == "" || s.fields[key] != "" {
				return s, bad
			}
			s.fields[key] = value
		}
	}
	return s, bad // cut off before the end of the summary
}

// Verification messages come from the callback on standard error. The
// summary of the handshake comes on standard output.
func parseOpenSSL(t Target, stdout, stderr []byte) (findings, error) {
	s, err := readOpenSSL(stdout)
	if err != nil {
		return nil, err
	}
	bad := errors.New("contradictory OpenSSL connection summary")
	fields := s.fields
	leafDepth, leafExpired := false, false
	for line := range strings.SplitSeq(string(stderr), "\n") {
		// The callback prints depth before the error.
		// X509_V_ERR_CERT_HAS_EXPIRED is 10 in x509_vfy.h.
		line = strings.TrimSuffix(line, "\r")
		if leafDepth && line == "verify error:num=10:certificate has expired" {
			leafExpired = true
		}
		leafDepth = strings.HasPrefix(line, "depth=0 ")
	}
	// The protocol and cipher describe just this handshake. Neither a
	// browser default nor an absent version can be inferred.
	q := opensslVersions[fields["Protocol"]]
	if q == "" {
		return nil, bad
	}
	out := findings{q: play.Yes}
	if q != play.QTLS13 {
		recordCipher(out, s.cipher)
	}
	// The negotiated group or the named ephemeral key, never the peer
	// certificate's curve or the signature used on the handshake.
	group := fields["Negotiated TLS1.3 group"]
	if group != "" && q != play.QTLS13 {
		return nil, bad
	}
	if group == "" {
		key := strings.TrimPrefix(fields["Peer Temp Key"], "ECDH, ")
		group, _, _ = strings.Cut(key, ", ")
	}
	switch group {
	case "X25519", "x25519":
		out[play.QX25519] = play.Yes
	case "P-256", "prime256v1", "secp256r1":
		out[play.QP256] = play.Yes
	default:
		if q == play.QTLS13 {
			recordKEM(out, group)
		}
	}
	// s_client offers the extension by default. TLS 1.3 has no such
	// extension, so only a TLS 1.2 handshake can show it.
	switch ems := fields["Extended master secret"]; {
	case q != play.QTLS12:
	case ems == "yes":
		out[play.QEMS] = play.Yes
	case ems == "no":
		out[play.QEMS] = play.No
	}
	if v := fields["stapled"]; v != "" {
		out[play.QOCSPStapled] = play.Answer(v)
	}
	if len(s.chain) != 0 {
		leaf := s.chain[0]
		// Only entry zero describes the signature on the leaf. The
		// handshake and other certificates can use different algorithms.
		switch leaf.signature {
		case "ecdsa-with-SHA256", "ecdsa-with-SHA384", "ecdsa-with-SHA512",
			"sha256WithRSAEncryption", "sha384WithRSAEncryption", "sha512WithRSAEncryption",
			"rsassaPss", "ED25519", "ED448":
			out[play.QCertPQ] = play.No
		default:
			if pqSig.MatchString(leaf.signature) {
				out[play.QCertPQ] = play.Yes
			}
		}
		// A self-signed leaf has no other signer to send.
		if leaf.issuer != "" && leaf.issuer != leaf.subject {
			out[play.QCertIssuerSent] = play.No
			for _, c := range s.chain[1:] {
				if c.subject == leaf.issuer {
					out[play.QCertIssuerSent] = play.Yes
				}
			}
		}
		// An expired certificate is another question.
		if end, err := time.Parse("Jan _2 15:04:05 2006 MST", leaf.notAfter); err == nil && end.After(now()) {
			out[play.QCertExpiresSoon] = play.No
			if end.Sub(now()) <= 30*24*time.Hour {
				out[play.QCertExpiresSoon] = play.Yes
			}
		}
	}
	// Verification: OK includes the date check when a certificate was
	// actually presented. An expiry error alone could refer to the issuer.
	if fields["Verification"] == "OK" {
		if leafExpired || fields["Verification error"] != "" {
			return nil, bad
		}
		if len(s.chain) != 0 {
			out[play.QCertExpired] = play.No
		}
	} else if leafExpired {
		out[play.QCertExpired] = play.Yes
	}
	// Verified peername and hostname mismatch come from -verify_hostname.
	if fields["Verification error"] == "hostname mismatch" {
		if fields["Verified peername"] != "" {
			return nil, bad
		}
		out[play.QCertName] = play.No
	} else if fields["Verified peername"] == t.Host && t.Host != "" {
		out[play.QCertName] = play.Yes
	}
	return out, nil
}

// CheckVersion rejects a known incompatible program before starting a
// scenario. Other adapters may mention LibreSSL in a library banner.
func CheckVersion(a Adapter, version string) error {
	if a.Name() == "openssl" && (version == "LibreSSL" || strings.HasPrefix(version, "LibreSSL ")) {
		return fmt.Errorf("found %.96q. The openssl adapter needs OpenSSL s_client. Put OpenSSL first on PATH", version)
	}
	return nil
}
