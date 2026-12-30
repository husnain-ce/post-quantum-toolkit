// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// Named groups by their number in the TLS registry. Go has no name for two of
// them, so all three are written the same way.
const (
	mlkem768   tls.CurveID = 0x0201
	mlkem1024  tls.CurveID = 0x0202
	kyberDraft tls.CurveID = 0x6399
)

var pqGroups = []struct {
	id tls.CurveID
	q  play.Question
}{
	{tls.X25519MLKEM768, play.QX25519MLKEM},
	{tls.SecP256r1MLKEM768, play.QP256MLKEM},
	{tls.SecP384r1MLKEM1024, play.QP384MLKEM},
	{mlkem1024, play.QMLKEM1024},
	{mlkem768, play.QMLKEM768},
	{kyberDraft, play.QKyberDraft},
}

func isPQ(id tls.CurveID) bool {
	for _, g := range pqGroups {
		if g.id == id {
			return true
		}
	}
	return false
}

// Controls are private observations. The unnamed virtual host cannot
// answer for the named host. The TLS 1.2 comparisons require multiple
// offers before we can assign a verdict.
const (
	withoutName play.Question = "control.no-sni"
	otherTLS13  play.Question = "control.tls13"
	rsaGCM      play.Question = "control.rsa-gcm"
	ecdheGCM    play.Question = "control.ecdhe-rsa-gcm"
	emsOffer    play.Question = "control.ems"
	bothGCM     play.Question = "control.both-gcm"
)

func tlsChecks(protocol play.Protocol, pool *x509.CertPool) ([]check, []check) {
	classical := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	all := append(slices.Clone(classical), tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, mlkem1024)
	var legacy, ecdhe, rsaOnly, tripleDES []uint16
	for _, suite := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
		if slices.Contains(suite.SupportedVersions, tls.VersionTLS13) {
			continue
		}
		legacy = append(legacy, suite.ID)
		if strings.HasPrefix(suite.Name, "TLS_ECDHE_") {
			ecdhe = append(ecdhe, suite.ID)
		}
		if strings.HasPrefix(suite.Name, "TLS_RSA_WITH_") {
			rsaOnly = append(rsaOnly, suite.ID)
		}
		if strings.Contains(suite.Name, "_3DES_") {
			tripleDES = append(tripleDES, suite.ID)
		}
	}
	var checks []check
	add := func(q play.Question, low, high uint16, curves []tls.CurveID, suites []uint16) {
		// Invalid and expired certificates are part of the lab. Verify the
		// presented chain separately so those facts remain observable.
		cfg := &tls.Config{
			ServerName:         play.Host,
			InsecureSkipVerify: true,
			MinVersion:         low,
			MaxVersion:         high,
			CurvePreferences:   curves,
			CipherSuites:       suites,
		}
		if q == withoutName {
			cfg.ServerName = ""
		}
		if (q == play.QPQDefault || q == withoutName) && protocol == play.TLS {
			cfg.NextProtos = []string{"h2", "http/1.1"}
		}
		checks = append(checks, check{q, func(conn net.Conn, o Observations) (Answer, string) {
			return handshake(conn, cfg, pool, q, o)
		}})
	}
	if protocol == play.SMTP {
		add(play.QStartTLS, tls.VersionTLS10, tls.VersionTLS13, all, legacy)
	}
	// Explicit preferences give the browser-like offer both an X25519
	// share and a hybrid share, independently of Go's changing defaults.
	browser := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
	add(play.QPQDefault, tls.VersionTLS12, tls.VersionTLS13, browser, nil)
	// Try the browser's hybrid on its own whilst the service is fresh.
	// An early success with both shares does not prove the single offer.
	add(play.QX25519MLKEM, tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768}, nil)
	add(play.QPQOnly, tls.VersionTLS10, tls.VersionTLS13, classical, legacy)
	add(play.QTLS13, tls.VersionTLS13, tls.VersionTLS13, all, nil)
	add(play.QTLS12, tls.VersionTLS12, tls.VersionTLS12, classical, legacy)
	// A gateway can drop an entire offer containing RSA key transport.
	// Keep the version fixed and try again without those suites.
	add(play.QTLS12, tls.VersionTLS12, tls.VersionTLS12, classical, ecdhe)
	add(play.QTLS11, tls.VersionTLS11, tls.VersionTLS11, classical, legacy)
	add(play.QTLS10, tls.VersionTLS10, tls.VersionTLS10, classical, legacy)
	add(play.QStaticRSA, tls.VersionTLS10, tls.VersionTLS12, classical, rsaOnly)
	add(play.Q3DES, tls.VersionTLS10, tls.VersionTLS12, classical, tripleDES)
	// Static RSA would allow a handshake without using the offered group.
	add(play.QX25519, tls.VersionTLS10, tls.VersionTLS13, []tls.CurveID{tls.X25519}, ecdhe)
	add(play.QP256, tls.VersionTLS10, tls.VersionTLS13, []tls.CurveID{tls.CurveP256}, ecdhe)
	for _, g := range pqGroups {
		if g.q == play.QX25519MLKEM {
			continue // already tried alongside the browser
		}
		if g.id == mlkem768 || g.id == kyberDraft || (g.id == mlkem1024 && g.id.String() != "MLKEM1024") {
			checks = append(checks, wireCheck(g.q, []tls.CurveID{g.id}, g.id))
		} else {
			add(g.q, tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{g.id}, nil)
		}
	}
	listed := []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
		mlkem768, mlkem1024, kyberDraft, tls.X25519}
	checks = append(checks, wireCheck(play.QPQRetry, listed, tls.X25519))
	add(withoutName, tls.VersionTLS12, tls.VersionTLS13, browser, nil)
	standard := checks
	checks = nil // collect the additional TLS 1.2 offers separately
	if protocol == play.TLS {
		rsa, ec := uint16(tls.TLS_RSA_WITH_AES_128_GCM_SHA256), uint16(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
		add(rsaGCM, tls.VersionTLS12, tls.VersionTLS12, classical, []uint16{rsa})
		add(ecdheGCM, tls.VersionTLS12, tls.VersionTLS12, classical, []uint16{ec})
		add(bothGCM, tls.VersionTLS12, tls.VersionTLS12, classical, []uint16{ec, rsa})
		checks = append(checks, signedOffer(play.QSHA1Signature, tls.CurveP256, tls.PKCS1WithSHA1),
			signedOffer(play.QSignedP224, 21, tls.PKCS1WithSHA256),
			signedOffer(emsOffer, tls.CurveP256, tls.PKCS1WithSHA256))
	}
	return standard, checks
}

func handshake(conn net.Conn, cfg *tls.Config, pool *x509.CertPool, q play.Question, o Observations) (Answer, string) {
	client := tls.Client(conn, cfg)
	if err := client.Handshake(); err != nil {
		var remote *net.OpError
		if errors.As(err, &remote) && remote.Op == "remote error" {
			// A repeated internal_error after SMTP 220 demonstrates a
			// failed upgrade. It says nothing about any particular group.
			if q == play.QStartTLS && remote.Err.Error() == tls.AlertError(80).Error() {
				return refused, err.Error()
			}
			if refusal(remote.Err) {
				// One rejected offer among lost replies is too little to
				// rule out a version. Require the same refusal twice.
				switch q {
				case play.QTLS10, play.QTLS11, play.QTLS12, play.QTLS13,
					play.QPQDefault, play.QStartTLS, bothGCM:
					return refused, err.Error()
				}
				return answer(q == play.QPQOnly), err.Error()
			}
		}
		return NoAnswer, err.Error()
	}
	s := client.ConnectionState()
	detail := fmt.Sprintf("%s, %s, %s", tls.VersionName(s.Version), s.CurveID, tls.CipherSuiteName(s.CipherSuite))
	if q == withoutName {
		return answer(isPQ(s.CurveID)), detail
	}
	// A large offer can be lost while smaller ones get through. Keep
	// independent proof of the version and upgrade from those exchanges.
	if s.Version == tls.VersionTLS13 && q != play.QTLS13 {
		o.add(otherTLS13, Yes, detail)
	}
	if isPQ(s.CurveID) {
		o.add(play.QPQ, Yes, detail)
	}
	if _, smtp := o[play.QStartTLS]; smtp && q != play.QStartTLS {
		o.add(play.QStartTLS, Yes, detail)
	}
	if len(s.PeerCertificates) > 0 {
		certificate(o, s.PeerCertificates, pool)
		o.add(play.QOCSPStapled, answer(len(s.OCSPResponse) > 0), fmt.Sprintf("%d bytes of stapled OCSP data", len(s.OCSPResponse)))
	}
	switch q {
	case bothGCM:
		return answer(s.CipherSuite == tls.TLS_RSA_WITH_AES_128_GCM_SHA256), detail
	case play.QPQDefault:
		return answer(isPQ(s.CurveID)), detail
	case play.QPQOnly:
		return No, detail
	}
	return Yes, detail
}

// crypto/tls wraps the peer's alert in a net.OpError with an unexported
// error type. Compare its text to Go's rendering of the public alert codes.
// Timeouts, internal errors and unrelated alerts do not show a refusal.
func refusal(err error) bool {
	for _, code := range []tls.AlertError{40, 47, 70, 71} {
		if err.Error() == code.Error() {
			return true
		}
	}
	return false
}

func certificate(o Observations, chain []*x509.Certificate, pool *x509.CertPool) {
	leaf := chain[0]
	name := play.Host
	if pool != nil {
		intermediates := x509.NewCertPool()
		for _, c := range chain[1:] {
			intermediates.AddCert(c)
		}
		_, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: intermediates})
		if err == nil {
			name += ", chain verified by lab authority"
		} else {
			name += ", chain did not verify with lab authority"
		}
	}
	// A trust failure alone cannot show that an issuer was omitted.
	issuerSent := slices.ContainsFunc(chain[1:], func(c *x509.Certificate) bool {
		return slices.Equal(leaf.RawIssuer, c.RawSubject) && leaf.CheckSignatureFrom(c) == nil
	})
	o.add(play.QCertIssuerSent, answer(issuerSent), fmt.Sprintf("%d certificates received, leaf issuer present: %t", len(chain), issuerSent))
	o.add(play.QCertName, answer(leaf.VerifyHostname(play.Host) == nil), name)
	now := time.Now()
	expiry := "leaf expires " + leaf.NotAfter.UTC().Format(time.RFC3339)
	o.add(play.QCertExpired, answer(now.After(leaf.NotAfter)), expiry)
	o.add(play.QCertExpiresSoon, answer(leaf.NotAfter.After(now) && !leaf.NotAfter.After(now.Add(30*24*time.Hour))), expiry)
	key := leaf.PublicKeyAlgorithm.String()
	weak := No
	if rsaKey, ok := leaf.PublicKey.(*rsa.PublicKey); ok {
		bits := rsaKey.N.BitLen()
		weak, key = answer(bits < 2048), fmt.Sprintf("RSA, %d bits", bits)
	} else if leaf.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		weak = NoAnswer
	}
	o.add(play.QCertWeakKey, weak, key)
	signature := leaf.SignatureAlgorithm.String()
	pq := answer(strings.HasPrefix(signature, "ML-DSA-"))
	if leaf.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		pq = NoAnswer
	}
	o.add(play.QCertPQ, pq, signature)
}

func summariseTLS(o Observations) {
	if v, other := o[play.QTLS13], o[otherTLS13]; v.Yes == 0 && other.Yes > 0 {
		v.Answer, v.Yes = Yes, other.Yes
		v.Trace = append(v.Trace, other.Trace...)
		o[play.QTLS13] = v
	}
	delete(o, otherTLS13)

	// A forced choice is not evidence of preference. Require both
	// single offers and a completed choice between those exact suites.
	if pair := o[bothGCM]; o[rsaGCM].Answer == Yes && o[ecdheGCM].Answer == Yes && pair.Refused == 0 && pair.Yes+pair.No > 0 {
		o[play.QPreferRSA] = pair
	}
	delete(o, rsaGCM)
	delete(o, ecdheGCM)
	delete(o, bothGCM)

	// A refused baseline offer says nothing about the extension or
	// why a more restricted offer failed.
	if baseline, ok := o[emsOffer]; ok {
		delete(o, emsOffer)
		if baseline.Refused == 0 {
			o[play.QEMS] = baseline
		}
		if baseline.Refused > 0 || baseline.Yes+baseline.No == 0 {
			for _, q := range []play.Question{play.QSHA1Signature, play.QSignedP224} {
				if o[q].Refused > 0 {
					o[q] = Observation{Answer: NoAnswer, Trace: []string{"no signed TLS 1.2 control exchange"}}
				}
			}
		}
	}

	// A completed classical-only offer is also evidence when the
	// general classical offer was lost.
	if o[play.QPQOnly].No == 0 {
		for _, q := range []play.Question{play.QTLS12, play.QTLS11, play.QTLS10, play.QX25519, play.QP256, play.QStaticRSA, play.Q3DES} {
			if a := o[q]; a.Answer == Yes {
				o.add(play.QPQOnly, No, "classical client completed "+string(q))
				break
			}
		}
	}
	v := o[play.QPQDefault]
	for _, line := range o[withoutName].Trace {
		v.Trace = append(v.Trace, "without server name (control) — "+line)
	}
	delete(o, withoutName)
	o[play.QPQDefault] = v

	// Support is existential. Refusing one hybrid cannot cancel a successful
	// exchange with another. A negative needs a refusal for every group.
	var missing Observation
	minNo := maxConnections
	for _, g := range pqGroups {
		a := o[g.q]
		switch a.Answer {
		case Yes:
			o[play.QPQ] = a
			return
		case NoAnswer:
			missing = a
		case No:
			minNo = min(minNo, a.No)
		}
	}
	switch {
	case o[play.QPQ].Yes > 0:
		// Another offer completed a post-quantum exchange.
		return
	case missing.Answer == NoAnswer:
		o[play.QPQ] = missing
	default:
		o[play.QPQ] = Observation{Answer: No, No: minNo, Trace: []string{"no — all post-quantum group offers refused"}}
	}
}
