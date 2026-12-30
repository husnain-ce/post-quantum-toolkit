// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"strings"
	"testing"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func TestTestSSL(t *testing.T) {
	a := tool(t, "testssl.sh")
	tls := sample(t, "testssl.json")
	smtp := sample(t, "testssl-smtp.json")
	want := result{
		play.QTLS10: play.No, play.QTLS11: play.Unknown, play.QTLS12: play.Yes, play.QTLS13: play.Yes,
		play.QStaticRSA: play.Yes, play.Q3DES: play.Yes,
		play.QPQ: play.Yes, play.QMLKEM768: play.Yes, play.QX25519MLKEM: play.Yes,
		play.QP256: play.Yes, play.QX25519: play.Yes,
		play.QCertName: play.Yes, play.QCertExpired: play.No, play.QCertWeakKey: play.No, play.QCertPQ: play.No,
	}
	check(t, a, play.TLS, tls, "", 0, want)
	check(t, a, play.TLS, "terminal report", tls, 3, want)
	check(t, a, play.TLS, "terminal report", tls, 242, nil)
	check(t, a, play.TLS, "", smtp, 0, nil)
	check(t, a, play.SMTP, "", tls, 0, nil)
	check(t, a, play.SMTP, "", smtp, 0, result{
		play.QTLS10: play.Yes, play.QTLS11: play.Unknown, play.QTLS13: play.No, play.QX25519: play.Yes,
		play.QCertName: play.No, play.QCertExpired: play.Yes, play.QCertWeakKey: play.Yes,
	})
	for _, bad := range []string{
		tls + "!", strings.Replace(tls, "20443", "20444", 1),
		strings.Replace(tls, "127.0.0.1", "127.0.0.2", 1),
		strings.Replace(tls, "localhost", "other.invalid", 1),
		strings.Replace(tls, `"scanTime": 5`, `"scanTime": "Scan interrupted"`, 1),
		strings.Replace(tls, `"scanTime": 5`, `"scanTime": 3, "scanTime": 5`, 1),
		strings.Replace(tls, `"finding"`, `"missing"`, 1),
		strings.Replace(tls, `"TLS1_2"`, `"TLS1"`, 1),
		strings.Replace(tls, `"serverDefaults": [`, `"serverDefaults": [{"id":"cert_expirationStatus","finding":"expired"},`, 1),
		strings.Replace(tls, `"pretest": []`, `"pretest": `+strings.Repeat("[", 18)+strings.Repeat("]", 18), 1),
		strings.Replace(tls, `"pretest": []`, `"pretest": "`+"\xff"+`"`, 1),
	} {
		check(t, a, play.TLS, "", bad, 0, nil)
	}
}

func TestTestSSLEvidence(t *testing.T) {
	a := tool(t, "testssl.sh")
	for _, tc := range []struct {
		sections string
		want     result
	}{
		{`"protocols":[{"id":"TLS1_3","finding":"offered with draft 28, final"}]`, result{play.QTLS13: play.Yes}},
		{`"protocols":[{"id":"TLS1_3","finding":"offered with draft 28"},{"id":"TLS1_2","finding":"offered?"}]`, result{}},
		{`"protocols":[{"id":"TLS1_1","finding":"not offered, and downgraded to SSLv3 rather than TLSv1.0"},{"id":"TLS1_2","finding":"connection failed rather than downgrading to TLSv1.1"}]`, result{play.QTLS11: play.No, play.QTLS12: play.Unknown}},
		{`"protocols":[{"id":"TLS1_3","finding":"unexpected results"},{"id":"TLS1","finding":"supported but couldn't detect a cipher (may need debugging)"}]`, result{play.QTLS10: play.Unknown, play.QTLS13: play.Unknown}},
		{`"protocols":[{"id":"FS_KEMs","finding":"MLKEM768"}],"serverDefaults":[{"id":"cert_trust","finding":"via CN only"},{"id":"cert_expirationStatus <hostCert#1>","finding":"expired"}]`, result{}},
		{`"fs":[{"id":"FS_KEMs","severity":"OK","finding":"SecP256r1MLKEM768 SecP384r1MLKEM1024 MLKEM1024 X25519Kyber768Draft00 "}]`, result{play.QPQ: play.Yes, play.QP256MLKEM: play.Yes, play.QP384MLKEM: play.Yes, play.QMLKEM1024: play.Yes, play.QKyberDraft: play.Yes}},
		{`"fs":[{"id":"FS_KEMs","severity":"OK","finding":"MLKEM512 "}]`, result{play.QPQ: play.Yes}},
		{`"fs":[{"id":"FS_KEMs","severity":"OK","finding":"X25519MLKEM768-other "}]`, result{}},
		{`"fs":[{"id":"FS_KEMs","severity":"WARN","finding":"could not check X25519MLKEM768"}]`, result{}},
		{`"serverPreferences":[{"id":"cipherorder_TLSv1_2","severity":"INFO","finding":"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA "}]`, result{play.Q3DES: play.Yes}},
		{`"serverPreferences":[{"id":"cipherlist_3DES_IDEA","finding":"offered"}]`, result{}},
		{`"serverDefaults":[{"id":"cert_keySize","finding":"EC 256 bits (curve P-256)"},{"id":"cert_signatureAlgorithm","finding":"ML-DSA-65"},{"id":"cert_expirationStatus","finding":"65 >= 60 days"}]`, result{play.QCertPQ: play.Yes, play.QCertExpired: play.No}},
		{`"serverDefaults":[{"id":"cert_signatureAlgorithm","finding":"SLH-DSA-SHA2-128s"},{"id":"cert_keySize","severity":"WARN","finding":"Server keys 1024 bits, unknown public key algorithm other"}]`, result{play.QCertPQ: play.Yes, play.QCertWeakKey: play.Unknown}},
		{`"serverDefaults":[{"id":"cert_keySize","finding":"RSA unknown bits"},{"id":"cert_signatureAlgorithm","finding":"unrecognised"},{"id":"cert_expirationStatus","finding":"not yet valid"}]`, result{}},
		{`"protocols":[]`, nil},
	} {
		t.Run(tc.sections[:strings.IndexByte(tc.sections, ':')], func(t *testing.T) {
			data := `{"scanTime":2,"scanResult":[{"targetHost":"localhost","ip":"127.0.0.1","port":"20443","service":"HTTP",` + tc.sections + `}]}`
			check(t, a, play.TLS, "", data, 0, tc.want)
		})
	}
}

// testssl.sh 3.2.1 writes a problem it meets before the scan as an entry
// ahead of the target. The report after it is complete.
func TestTestSSLEarlyWarning(t *testing.T) {
	a := tool(t, "testssl.sh")
	const target = `{"targetHost":"localhost","ip":"127.0.0.1","port":"20443","service":"HTTP","protocols":[{"id":"TLS1_3","severity":"OK","finding":"offered with final"}]}`
	const warning = `{"id":"optimal_proto","severity":"WARN","finding":"Your OpenSSL cannot connect to 127.0.0.1:20443."}`
	for before, want := range map[string]result{
		warning:                  {play.QTLS13: play.Yes},
		warning + "," + warning:  {play.QTLS13: play.Yes},
		`{"id":"optimal_proto"}`: nil,
		`{}`:                     nil,
		target:                   nil,
	} {
		check(t, a, play.TLS, "", `{"scanTime":2,"scanResult":[`+before+`,`+target+`]}`, 0, want)
	}
	check(t, a, play.TLS, "", `{"scanTime":2,"scanResult":[`+warning+`]}`, 0, nil)
}

func TestNmapTLS(t *testing.T) {
	a := tool(t, "nmap")
	tls := sample(t, "nmap-tls.xml")
	want := result{play.QTLS10: play.Yes, play.QTLS12: play.Yes, play.QTLS13: play.Yes,
		play.QStaticRSA: play.Yes, play.Q3DES: play.Yes, play.QX25519: play.Yes}
	check(t, a, play.TLS, tls, "", 0, want)
	check(t, a, play.TLS, tls, "", 1, nil)
	check(t, a, play.SSH, tls, "", 0, nil)
	mod := strings.NewReplacer("TLSv1.0", "TLSv1.1", "ecdh_x25519", "secp256r1",
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA").Replace(tls)
	check(t, a, play.TLS, mod, "", 0, result{play.QTLS11: play.Yes, play.QTLS12: play.Yes, play.QTLS13: play.Yes, play.QP256: play.Yes})
	mod = strings.ReplaceAll(mod, "ECDHE_RSA", "ECDHE_ECDSA")
	check(t, a, play.TLS, mod, "", 0, result{play.QTLS11: play.Yes, play.QTLS12: play.Yes, play.QTLS13: play.Yes})
	mod = strings.NewReplacer(`key="ciphers"`, `key="warnings"`, `output="..."`, `output="TLSv1.2 TLS_RSA_WITH_3DES_EDE_CBC_SHA"`).Replace(tls)
	check(t, a, play.TLS, mod, "", 0, result{})
	for _, bad := range []string{
		tls + "extra", tls + "<other/>",
		strings.Replace(tls, "20443", "20444", 1),
		strings.Replace(tls, "127.0.0.1", "127.0.0.2", 1),
		strings.Replace(tls, "open", "closed", 1),
		strings.Replace(tls, "success", "error", 1),
		strings.Replace(tls, "<host>", "<host/><host>", 1),
		strings.Replace(tls, "<host>", "<host>"+strings.Repeat("<a>", 25)+strings.Repeat("</a>", 25), 1),
		strings.Replace(tls, "<port ", "<port portid=\"20443\" ", 1),
		strings.Replace(tls, "<elem key=\"name\">", `<elem key="name">other</elem><elem key="name">`, 1),
		strings.Replace(tls, "rsa 2048", "<nested/>", 1),
		strings.Replace(tls, `key="name"`, `key="other"`, 1),
		strings.Replace(tls, `<elem key="strength">`, `<elem key="kex_info">`, 1),
		strings.Replace(tls, "rsa 2048", "&unknown;", 1),
	} {
		check(t, a, play.TLS, bad, "", 0, nil)
	}
}

func TestNmapSSH(t *testing.T) {
	a := tool(t, "nmap")
	ssh := sample(t, "nmap-ssh.xml")
	check(t, a, play.SSH, ssh, "", 0, result{play.QSSHHostRSA1: play.Yes})
	mod := strings.Replace(ssh, "ssh-rsa", "rsa-sha2-512", 1)
	check(t, a, play.SSH, mod, "", 0, result{play.QSSHHostRSA1: play.No})
	mod = strings.Replace(ssh, "server_host_key_algorithms", "other", 1)
	check(t, a, play.SSH, mod, "", 0, result{})
	for _, bad := range []string{
		strings.Replace(ssh, "ssh-rsa", "", 1),
		strings.Replace(ssh, "ssh-rsa", "ssh-rsa,ssh-dss", 1),
		strings.Replace(ssh, "<elem>ssh-rsa</elem>", "<name>ssh-rsa</name>", 1),
		strings.Replace(ssh, "<elem>ssh-rsa</elem>", "ssh-rsa", 1),
		strings.Replace(ssh, "mac_algorithms", "server_host_key_algorithms", 1),
	} {
		check(t, a, play.SSH, bad, "", 0, nil)
	}
}

// atRecording makes the recorded certificates as old as when they were seen.
func atRecording(t *testing.T) {
	t.Helper()
	old := now
	now = func() time.Time { return time.Date(2026, 12, 30, 2, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { now = old })
}

func TestOpenSSL(t *testing.T) {
	a := tool(t, "openssl")
	atRecording(t)
	for _, tc := range []struct {
		file     string
		protocol play.Protocol
		want     result
	}{
		// TLS 1.3, a stapled response and the whole chain.
		{"openssl", play.TLS, result{play.QCertPQ: play.No, play.QTLS13: play.Yes, play.QPQ: play.Yes, play.QX25519MLKEM: play.Yes,
			play.QOCSPStapled: play.Yes, play.QCertIssuerSent: play.Yes, play.QCertExpiresSoon: play.Yes}},
		// TLS 1.2 with RSA key transport. Which the server prefers takes two handshakes.
		{"openssl-tls12", play.TLS, result{play.QCertPQ: play.No, play.QTLS12: play.Yes, play.QStaticRSA: play.Yes, play.QEMS: play.Yes,
			play.QOCSPStapled: play.No, play.QCertIssuerSent: play.No, play.QCertExpiresSoon: play.Yes,
			play.QCertExpired: play.No, play.QCertName: play.Yes}},
		{"openssl-incomplete", play.TLS, result{play.QCertPQ: play.No, play.QTLS13: play.Yes, play.QPQ: play.Yes, play.QX25519MLKEM: play.Yes,
			play.QOCSPStapled: play.No, play.QCertIssuerSent: play.No, play.QCertExpiresSoon: play.Yes}},
		{"openssl-expired", play.TLS, result{play.QCertPQ: play.No, play.QTLS13: play.Yes, play.QPQ: play.Yes, play.QX25519MLKEM: play.Yes,
			play.QOCSPStapled: play.No, play.QCertIssuerSent: play.No, play.QCertExpired: play.Yes}},
		{"openssl-smtp", play.SMTP, result{play.QCertPQ: play.No, play.QTLS13: play.Yes, play.QPQ: play.Yes, play.QX25519MLKEM: play.Yes,
			play.QOCSPStapled: play.No, play.QCertIssuerSent: play.No, play.QCertExpiresSoon: play.Yes,
			play.QCertName: play.No}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			check(t, a, tc.protocol, sample(t, tc.file+".txt"), sample(t, tc.file+"-stderr.txt"), 0, tc.want)
		})
	}
}

func TestOpenSSLRefuses(t *testing.T) {
	a := tool(t, "openssl")
	good := sample(t, "openssl.txt")
	// A handshake that stops part way prints a certificate and still fails.
	check(t, a, play.TLS, good, "", 1, nil)
	cut, _, _ := strings.Cut(good, "New, ")
	for _, bad := range []string{
		cut,
		cut + "New, (NONE), Cipher is (NONE)\n---\n",
		strings.Replace(good, "CONNECTED(", "", 1),
		strings.Replace(good, "Protocol: TLSv1.3", "Protocol: TLSv1.2", 1),
		strings.Replace(good, "Protocol: TLSv1.3", "Protocol: DTLSv1.2", 1),
		strings.Replace(good, "Protocol: TLSv1.3", "Protocol: TLSv1.3\nProtocol: TLSv1.2", 1),
		strings.Replace(good, " 1 s:", " 7 s:", 1),
		good + good,
	} {
		check(t, a, play.TLS, bad, "", 0, nil)
	}
}

// What follows the summary is data from the server.
func TestOpenSSLIgnoresServerData(t *testing.T) {
	a := tool(t, "openssl")
	atRecording(t)
	const summary = "CONNECTED(00000003)\n---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nProtocol: TLSv1.3\n"
	check(t, a, play.TLS, summary+"---\nProtocol: TLSv1\nVerification: OK\n    OCSP Response Status: successful (0x0)\n", "", 0,
		result{play.QTLS13: play.Yes})
}

func TestOpenSSLDoesNotExtrapolate(t *testing.T) {
	a := tool(t, "openssl")
	atRecording(t)
	for _, tc := range []struct {
		protocol, cipher, more string
		want                   result
	}{
		{"TLSv1.3", "TLS_AES_256_GCM_SHA384", "Negotiated TLS1.3 group: x25519", result{play.QTLS13: play.Yes, play.QX25519: play.Yes}},
		{"TLSv1.3", "TLS_AES_256_GCM_SHA384", "Negotiated TLS1.3 group: MLKEM768", result{play.QTLS13: play.Yes, play.QPQ: play.Yes, play.QMLKEM768: play.Yes}},
		{"TLSv1.3", "TLS_AES_256_GCM_SHA384", "Negotiated TLS1.3 group: other\nVerification error: certificate has expired\n    Extended master secret: no", result{play.QTLS13: play.Yes}},
		{"TLSv1.2", "AES128-GCM-SHA256", "    Extended master secret: no\nVerification: OK", result{play.QTLS12: play.Yes, play.QStaticRSA: play.Yes, play.QEMS: play.No}},
		{"TLSv1.1", "DES-CBC3-SHA", "    Extended master secret: yes", result{play.QTLS11: play.Yes, play.QStaticRSA: play.Yes, play.Q3DES: play.Yes}},
		{"TLSv1", "ECDHE-RSA-AES128-SHA", "Peer Temp Key: X25519, 253 bits\n    OCSP Response Status: trylater (0x3)", result{play.QTLS10: play.Yes, play.QX25519: play.Yes}},
		// A self-signed leaf has no other signer, and a leaf that ended is not "ending soon".
		{"TLSv1.3", "TLS_AES_128_GCM_SHA256", "Certificate chain\n 0 s:CN=a\n   i:CN=a\n   v:NotBefore: x; NotAfter: Jan  1 00:00:00 2026 GMT\n---", result{play.QTLS13: play.Yes}},
		{"TLSv1.3", "TLS_AES_128_GCM_SHA256", "Certificate chain\n 0 s:CN=a\n   i:CN=b\n   v:NotBefore: x; NotAfter: Mar 30 00:00:00 2027 GMT\n 1 s:CN=c\n---", result{play.QTLS13: play.Yes, play.QCertIssuerSent: play.No, play.QCertExpiresSoon: play.No}},
	} {
		out := "CONNECTED(00000003)\n" + tc.more + "\n---\nNew, TLSv1.3, Cipher is " + tc.cipher + "\nProtocol: " + tc.protocol + "\n"
		if tc.protocol != "TLSv1.3" {
			out = "CONNECTED(00000003)\n---\nNew, TLSv1.0, Cipher is " + tc.cipher + "\n" + tc.more + "\nProtocol: " + tc.protocol + "\n"
		}
		check(t, a, play.TLS, out+"---\n", "", 0, tc.want)
	}
}

func TestOpenSSLExpiryDepth(t *testing.T) {
	a := tool(t, "openssl")
	atRecording(t)
	out, s := sample(t, "openssl-expired.txt"), sample(t, "openssl-expired-stderr.txt")
	other := result{play.QCertPQ: play.No, play.QTLS13: play.Yes, play.QPQ: play.Yes, play.QX25519MLKEM: play.Yes, play.QOCSPStapled: play.No, play.QCertIssuerSent: play.No}
	for _, prefix := range []string{"depth=1", "depth=00", "depth=0 CN=localhost\ndepth=1", "unknown"} {
		check(t, a, play.TLS, out, strings.Replace(s, "depth=0", prefix, 1), 0, other)
	}
	check(t, a, play.TLS, strings.Replace(out, "Verification error: certificate has expired", "Verification: OK", 1), s, 0, nil)
}

func TestOpenSSLLeafSignature(t *testing.T) {
	atRecording(t)
	chain := sample(t, "openssl.txt")
	const alg = "; sigalg: ecdsa-with-SHA256"
	if strings.Count(chain, alg) < 2 {
		t.Fatal("need both leaf and issuer signatures")
	}
	for _, tc := range []struct {
		leaf string
		want play.Answer
	}{
		{alg, play.No},
		{"; sigalg: ML-DSA-65", play.Yes},
		{"; sigalg: ML-DSA-65-other", ""},
		{"", ""},
	} {
		out := strings.Replace(chain, alg, tc.leaf, 1)
		got, err := tool(t, "openssl").Parse(target(play.TLS), []byte(out), nil, 0)
		if err != nil || got[play.QCertPQ] != tc.want {
			t.Errorf("leaf %q: %v, %v", tc.leaf, got, err)
		}
	}
}
