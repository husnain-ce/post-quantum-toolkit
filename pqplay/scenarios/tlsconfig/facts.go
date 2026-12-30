// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlsconfig

import (
	"crypto/tls"
	"fmt"
	"slices"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func (p profile) facts() []play.Fact {
	var facts []play.Fact
	add := func(q play.Question, yes bool, ifYes, ifNo string) {
		if yes {
			facts = append(facts, play.Fact{Question: q, Answer: play.Yes, Why: ifYes})
		} else {
			facts = append(facts, play.Fact{Question: q, Answer: play.No, Why: ifNo})
		}
	}

	for _, v := range []struct {
		q  play.Question
		id uint16
	}{
		{play.QTLS10, tls.VersionTLS10}, {play.QTLS11, tls.VersionTLS11},
		{play.QTLS12, tls.VersionTLS12}, {play.QTLS13, tls.VersionTLS13},
	} {
		name := tls.VersionName(v.id)
		add(v.q, p.min <= v.id && v.id <= p.max,
			"A client offering only "+name+" can complete the handshake.",
			"The server sends a fatal alert when the client offers only "+name+".")
	}

	// A configured group counts only if a client can negotiate it.
	has := func(g tls.CurveID) bool { return slices.Contains(p.groups, g) }
	tls13 := p.max == tls.VersionTLS13
	x := tls13 && has(tls.X25519MLKEM768)
	p256 := tls13 && has(tls.SecP256r1MLKEM768)
	p384 := tls13 && has(tls.SecP384r1MLKEM1024)
	pq := x || p256 || p384
	classicalGroups := has(tls.X25519) || has(tls.CurveP256) || has(tls.CurveP384) || has(tls.CurveP521)
	required := pq && !classicalGroups

	noPQ := "TLS 1.3 accepts only classical groups here."
	if !tls13 {
		noPQ = "The server stops at TLS 1.2, which cannot negotiate these hybrids."
	}
	add(play.QPQ, pq, "A client can complete TLS 1.3 with a hybrid group that includes ML-KEM.", noPQ)

	// The browser offer sends shares for X25519MLKEM768 and X25519,
	// and lists P-256 and P-384 as well.
	noDefault := "The browser completes the handshake with a classical group."
	if required {
		noDefault = "The browser offers only one hybrid, X25519MLKEM768, and the server requires a different one."
	} else if p.suites == onlyRSA {
		noDefault = "The browser cannot connect because it offers no RSA key transport suite."
	}
	add(play.QPQDefault, x, "The server chooses the browser's X25519MLKEM768 share.", noDefault)
	add(play.QPQRetry, pq,
		"When a client lists all three hybrids but sends only an X25519 share, the server requests a hybrid share.", noPQ)

	classical := "A client offering only classical groups can complete the handshake."
	if p.suites == onlyRSA {
		classical = "A TLS 1.2 client can connect using RSA key transport alone."
	}
	add(play.QPQOnly, required, "The server accepts only hybrids and rejects a classical offer.", classical)

	group := func(q play.Question, ok bool, name string) {
		add(q, ok, fmt.Sprintf("A client offering %s alone completes the handshake.", name),
			fmt.Sprintf("The server rejects a client limited to %s.", name))
	}
	group(play.QX25519MLKEM, x, "X25519MLKEM768")
	group(play.QP256MLKEM, p256, "SecP256r1MLKEM768")
	group(play.QP384MLKEM, p384, "SecP384r1MLKEM1024")
	group(play.QMLKEM1024, false, "MLKEM1024 without a classical group")
	group(play.QKyberDraft, false, "the withdrawn X25519Kyber768Draft00 group")
	group(play.QX25519, p.suites != onlyRSA && has(tls.X25519), "X25519")
	group(play.QP256, p.suites != onlyRSA && has(tls.CurveP256), "P-256")

	add(play.QStaticRSA, p.suites == withRSA || p.suites == onlyRSA,
		"A TLS 1.2 client can use RSA key transport with AES-128-GCM.",
		"No handshake succeeds when the client offers only RSA key transport suites.")
	if p.preferred != 0 {
		add(play.QPreferRSA, p.preferred == tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			"Both suites work alone and the server chooses RSA key transport from the pair.",
			"Both suites work alone and the server chooses ECDHE from the pair.")
	}
	add(play.Q3DES, p.suites == with3DES,
		"A TLS 1.2 client can use 3DES with ECDHE and an RSA signature.",
		"The server rejects 3DES with either ECDHE or RSA key transport.")

	if p.leaf == tenDays || p.leaf == ninetyDays {
		add(play.QCertExpiresSoon, p.leaf == tenDays,
			"The leaf expires ten days after the server starts.",
			"The leaf expires ninety days after the server starts.")
	}
	if p.leaf == completeChain || p.leaf == incompleteChain || p.leaf == mldsaChain {
		add(play.QCertIssuerSent, p.leaf != incompleteChain,
			"The intermediate sent with the leaf verifies its signature and leads to the test root.",
			"The server sends the leaf alone and leaves out the intermediate that signed it.")
	}
	if p.leaf == stapled || p.leaf == noStaple {
		add(play.QOCSPStapled, p.leaf == stapled,
			"The certificate comes with a signed OCSP response for its serial number.",
			"The client requests OCSP stapling and receives the certificate without a response.")
	}
	add(play.QCertPQ, p.leaf == mldsaChain,
		"The intermediate signs the leaf certificate with ML-DSA-65.",
		"The certificate bears an ECDSA signature with SHA-256.")
	unexpired := "The certificate is within its validity period."
	if p.leaf == future {
		unexpired = "Both the start and end of the validity period are in the future."
	}
	add(play.QCertExpired, p.leaf == expired, "The certificate's validity period has ended.", unexpired)
	strong := "The certificate has no RSA public key."
	if p.leaf == rsa2048 {
		strong = "The certificate's RSA modulus is exactly 2048 bits long."
	}
	add(play.QCertWeakKey, p.leaf == rsa1024, "The certificate's RSA modulus is only 1024 bits long.", strong)
	add(play.QCertName, p.leaf != wrongName,
		"The certificate lists "+play.Host+" as a subject alternative name.",
		"The certificate covers only other.invalid, so it cannot identify "+play.Host+".")
	return facts
}
