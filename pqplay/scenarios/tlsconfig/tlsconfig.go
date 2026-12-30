// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package tlsconfig holds TLS servers as administrators set them up.
package tlsconfig

import (
	"crypto/tls"
	"net"
	"slices"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// A profile is copied before changing one setting. The group lists are
// read-only. TLS 1.3 chooses its own cipher suites.
type profile struct {
	min, max  uint16
	groups    []tls.CurveID
	suites    suiteSet
	leaf      certificate
	preferred uint16
}

type suiteSet int

const (
	ecdhe suiteSet = iota
	withRSA
	onlyRSA
	with3DES
)

type certificate string

const (
	expired         certificate = "expired"
	future          certificate = "future"
	selfSigned      certificate = "self-signed"
	wrongName       certificate = "wrong-name"
	rsa1024         certificate = "rsa1024"
	rsa2048         certificate = "rsa2048"
	ed25519         certificate = "ed25519"
	p384            certificate = "p384"
	tenDays         certificate = "ten-days"
	ninetyDays      certificate = "ninety-days"
	completeChain   certificate = "complete-chain"
	mldsaChain      certificate = "mldsa"
	incompleteChain certificate = "incomplete-chain"
	stapled         certificate = "stapled"
	noStaple        certificate = "no-staple"
)

// All returns this family's scenarios in permanent number order.
func All() []play.Scenario {
	hybrids := []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	classical := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	base := profile{min: tls.VersionTLS12, max: tls.VersionTLS13, groups: slices.Concat(hybrids, classical), suites: ecdhe}
	v13, v12, v11, v10 := base, base, base, base
	v13.min = tls.VersionTLS13
	v12.max = tls.VersionTLS12
	v11.min = tls.VersionTLS11
	v10.min = tls.VersionTLS10

	rsa := base.withLeaf(rsa2048)
	transport, tripleDES := rsa, rsa
	transport.suites = withRSA
	tripleDES.suites = with3DES
	transport12 := transport
	transport12.max = tls.VersionTLS12
	static := transport12
	static.suites = onlyRSA
	preferRSA, preferECDHE := transport12, transport12
	preferRSA.preferred = tls.TLS_RSA_WITH_AES_128_GCM_SHA256
	preferECDHE.preferred = tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256

	return []play.Scenario{
		base.scenario(101, "hybrid", "Hybrid TLS 1.3 alongside TLS 1.2",
			"A browser gets X25519MLKEM768, but a TLS 1.2 client still connects. One handshake cannot show whether every client needs a hybrid."),
		v13.scenario(102, "tls13", "TLS 1.3 only",
			"Removing TLS 1.2 from server 101 leaves classical groups available. Requiring TLS 1.3 alone still lets clients use X25519."),
		base.withGroups(classical...).scenario(103, "classical", "Classical groups only",
			"This server offers the same versions as 101. A scanner that infers hybrid support from TLS 1.3 will miss the change in groups."),
		v12.scenario(104, "tls12", "TLS 1.2 only",
			"Capping server 101 at TLS 1.2 makes all three hybrids unusable. A list of configured groups can overstate what clients can use."),
		v11.scenario(105, "tls11-enabled", "TLS 1.1 still enabled",
			"A browser gets the same hybrid as on 101. A separate offer of TLS 1.1 reveals that the server still accepts it."),
		v10.scenario(106, "tls10-enabled", "TLS 1.0 and 1.1 still enabled",
			"Lowering the minimum on 105 by one version lets TLS 1.0 clients connect. A TLS 1.1 check alone cannot tell these servers apart."),

		v13.withGroups(hybrids...).scenario(107, "hybrid-required", "Any of three hybrids required",
			"Removing the classical groups from 102 leaves the browser's result unchanged. A scanner needs a classical offer to tell whether the server requires a hybrid."),
		v13.withGroups(tls.X25519MLKEM768).scenario(108, "x25519mlkem768", "X25519MLKEM768 only",
			"A browser sees the same result as on 107. A client limited to the P-256 or P-384 hybrid can no longer connect."),
		v13.withGroups(tls.SecP256r1MLKEM768).scenario(109, "p256mlkem768", "SecP256r1MLKEM768 only",
			"The browser offers the wrong hybrid and cannot connect. The P-256 hybrid works, and a separate classical-only offer shows that the server requires a hybrid."),
		v13.withGroups(tls.SecP384r1MLKEM1024).scenario(110, "p384mlkem1024", "SecP384r1MLKEM1024 only",
			"A scanner that tries only hybrids with ML-KEM-768 misses this server. The P-384 hybrid uses ML-KEM-1024."),

		rsa.scenario(111, "rsa2048", "RSA-2048 for signatures",
			"The certificate key changes from P-256 on 101 to RSA. The server still uses ephemeral key exchange, so the certificate alone cannot establish RSA key transport."),
		transport.scenario(112, "rsa-transport", "RSA key transport available",
			"A TLS 1.3 client gets the same hybrid as on 111. A TLS 1.2 client can now choose RSA key transport and lose forward secrecy."),
		transport12.scenario(113, "rsa-transport-tls12", "TLS 1.2 with ECDHE or RSA key transport",
			"Switching off TLS 1.3 on 112 removes the hybrids. A client can still choose ephemeral keys on TLS 1.2."),
		static.scenario(114, "rsa-only", "RSA key transport only",
			"Removing ECDHE from 113 leaves only RSA key transport. A client that insists on forward secrecy can miss a working TLS 1.2 service."),
		tripleDES.scenario(115, "3des", "3DES with ephemeral key exchange",
			"Adding a 3DES suite to 111 changes the cipher choices. The RSA key still signs the exchange, so finding 3DES alone cannot establish RSA key transport."),

		base.withLeaf(expired).scenario(116, "expired", "Expired certificate",
			"Expiry can stop a client that checks certificates. The server still offers the same three hybrids as 101."),
		base.withLeaf(future).scenario(117, "future", "Certificate valid from tomorrow",
			"This certificate fails the time check because its validity has yet to start. Calling every time error an expiry hides that distinction."),
		base.withLeaf(selfSigned).scenario(118, "self-signed", "Self-signed certificate",
			"The lab authority cannot vouch for this certificate. Its name still matches and its hybrid choices are unchanged from 101."),
		base.withLeaf(wrongName).scenario(119, "wrong-name", "Certificate for another name",
			"The lab authority signed this certificate, but it covers a different host. Chain checks alone miss the name mismatch."),
		base.withLeaf(rsa1024).scenario(120, "rsa1024", "RSA-1024 certificate",
			"Halving the RSA key size on 111 changes the signing key strength. A hybrid exchange can still accompany a weak certificate key."),
		base.withLeaf(ed25519).scenario(121, "ed25519", "Ed25519 certificate",
			"Ed25519 authenticates the server while X25519MLKEM768 exchanges keys. Similar names can lead a scanner to confuse their roles."),
		base.withLeaf(p384).scenario(122, "p384", "P-384 certificate",
			"A P-384 signing key does not force the P-384 hybrid. The browser still gets X25519MLKEM768 as on 101."),
		preferRSA.scenario(123, "prefer-rsa", "RSA key transport wins over ECDHE",
			"Both choices work alone. A client offering both loses forward secrecy even though the server supports ECDHE."),
		preferECDHE.scenario(124, "prefer-ecdhe", "ECDHE wins over RSA key transport",
			"The same two choices work as on 123. The server picks ECDHE when it can, but a client can still get RSA key transport."),
		base.withLeaf(stapled).scenario(125, "stapled", "A stapled certificate status",
			"The server sends a signed OCSP response when asked. Reading the certificate alone misses it."),
		base.withLeaf(noStaple).scenario(126, "no-staple", "No stapled status",
			"The same kind of certificate arrives without an OCSP response. Silence about status does not mean the certificate was revoked."),
		base.withLeaf(tenDays).scenario(127, "expires-10-days", "Certificate expires in ten days",
			"An expiry check can pass today and still miss a renewal due this month. Check how much time the leaf has left."),
		base.withLeaf(ninetyDays).scenario(128, "expires-90-days", "Certificate expires in ninety days",
			"The lab authority expires sooner than the leaf. Check the leaf's own end date when reporting its renewal window."),
		base.withLeaf(completeChain).scenario(129, "complete-chain", "Complete certificate chain",
			"The server supplies the intermediate that signed the leaf. A client still needs to trust the test root."),
		base.withLeaf(incompleteChain).scenario(130, "incomplete-chain", "Missing intermediate certificate",
			"A cached intermediate can hide a gap. A client with only the test root cannot build a path from this leaf."),
		base.withLeaf(mldsaChain).scenario(131, "mldsa", "ML-DSA-65 signature on a P-256 certificate",
			"As on config-complete-chain, the server signs the handshake with ECDSA. Here an ML-DSA-65 intermediate signs the leaf. A client without ML-DSA cannot verify that signature, even with the test root."),
	}
}

func (p profile) withGroups(groups ...tls.CurveID) profile {
	p.groups = groups
	return p
}

func (p profile) withLeaf(leaf certificate) profile {
	p.leaf = leaf
	return p
}

func (p profile) scenario(number int, id, title, teaches string) play.Scenario {
	return play.Scenario{
		Number: number, ID: "config-" + id, Family: "config", Protocol: play.TLS,
		Title: title, Teaches: teaches, Facts: p.facts(), New: p.handler,
	}
}

func (p profile) handler(lab *play.Lab) (play.Handler, error) {
	cert, err := p.leaf.issue(lab)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             p.min,
		MaxVersion:             p.max,
		CurvePreferences:       p.groups,
		CipherSuites:           p.suites.ids(),
		SessionTicketsDisabled: true,
	}
	if p.preferred != 0 {
		// Go treats CipherSuites as a set. Restrict the choice for
		// this connection only, leaving single offers available.
		preferred := cfg.Clone()
		preferred.CipherSuites = []uint16{p.preferred}
		cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if slices.Contains(h.CipherSuites, p.preferred) {
				return preferred, nil
			}
			return nil, nil
		}
	}
	return play.HandlerFunc(func(c net.Conn) {
		server := tls.Server(c, cfg)
		if server.Handshake() == nil {
			server.Close()
		}
	}), nil
}

func (set suiteSet) ids() []uint16 {
	var ids []uint16
	if set != onlyRSA {
		for _, suite := range tls.CipherSuites() {
			if slices.Contains(suite.SupportedVersions, tls.VersionTLS12) {
				ids = append(ids, suite.ID)
			}
		}
	}
	switch set {
	case withRSA, onlyRSA:
		ids = append(ids, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA)
	case with3DES:
		ids = append(ids, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA)
	}
	return ids
}

// Resolve dates when the handler starts, even if All was called much earlier.
func (leaf certificate) spec() play.CertSpec {
	switch leaf {
	case tenDays, ninetyDays:
		now := time.Now()
		days := 10
		if leaf == ninetyDays {
			days = 90
		}
		return play.CertSpec{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Duration(days) * 24 * time.Hour)}
	case expired:
		now := time.Now()
		return play.CertSpec{NotBefore: now.Add(-12 * time.Hour), NotAfter: now.Add(-6 * time.Hour)}
	case future:
		return play.CertSpec{NotBefore: time.Now().Add(24 * time.Hour)}
	case selfSigned:
		return play.CertSpec{SelfSigned: true}
	case wrongName:
		return play.CertSpec{Names: []string{"other.invalid"}}
	default:
		return play.CertSpec{Key: string(leaf)}
	}
}
